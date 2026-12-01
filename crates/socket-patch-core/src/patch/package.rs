//! Bounded tarball readers.
//!
//! The vendored and hosted backends read registry tarballs (npm `.tgz`,
//! PyPI sdists) into memory through these helpers. Entry paths are
//! **normalized** (the `package/` prefix is stripped), and every reader
//! enforces the path-safety gate below and the size and entry-count limits
//! of `patch::archive_limits`, where the numbers and the packages they
//! were measured on are.
//!
//! A tarball past a limit is [`ArchiveError::TooLarge`], and the text says
//! which limit. Reaching a limit is never read as the end of the archive:
//! an entry that lies past it is one the installers extract, so a reader
//! that stopped there would vouch for a tarball it has not seen the end of.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use flate2::read::GzDecoder;
use tar::Archive;

use crate::patch::apply::{is_safe_relative_subpath, normalize_file_path};
use crate::patch::archive_limits::{ArchiveLimits, Bounded, Budget, Unpacked};

/// Errors produced while reading a tarball.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("archive I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("entry path {0:?} escapes the archive root")]
    UnsafePath(String),
    /// The archive is past a limit the readers hold one to: its entry
    /// count, what it may unpack to, or what it may unpack to for its own
    /// size. The text names the limit, and what the archive holds or
    /// unpacks to where its own headers say.
    #[error("{0}")]
    TooLarge(String),
    /// Strict decoding only: the archive is not in the canonical shape an
    /// installer extracts exactly as decoded (see
    /// [`read_archive_bytes_to_map_strict`]).
    #[error("entry {0:?} is not canonical")]
    NonCanonical(String),
}

impl ArchiveError {
    /// Whether the archive was refused for its size, not for what it holds:
    /// its contents were not checked.
    pub fn is_too_large(&self) -> bool {
        matches!(self, ArchiveError::TooLarge(_))
    }
}

/// The key two archive member names collide under on a case-insensitive
/// filesystem, or `None` when the name is outside the strict shape: ASCII
/// only (no Unicode case-folding / normalization aliases), no backslash,
/// no empty/`.`/`..` segment smuggled past a string compare. Used by the
/// strict tarball and wheel decoders so every member an installer would
/// write has exactly one decoded twin.
pub(crate) fn canonical_member_key(name: &str) -> Option<String> {
    if !name.is_ascii() || name.contains('\\') || name.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let mut segs = Vec::new();
    for seg in name.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s => segs.push(s.to_ascii_lowercase()),
        }
    }
    if segs.is_empty() {
        return None;
    }
    Some(segs.join("/"))
}

/// Read a `.tar.gz` archive into a map of `normalized_path -> bytes`: the
/// regular files under `package/`, keyed by the rest of their path. An
/// entry anywhere else is held to the same path-safety gate and size
/// limits and then left out, since an npm-family installer writes it
/// somewhere else or nowhere.
///
/// Returns an error if any entry path is absolute or contains `..`
/// components. Symlinks and other non-regular entries are silently
/// skipped. The reader is hard-capped against decompression-bomb /
/// memory-exhaustion attacks: the bytes it inflates (in all, and for the
/// archive's own size), the size a member declares, and the entry count
/// are all bounded.
///
/// Note: we never call `tar::Archive::unpack`; the bytes are buffered
/// and later written through `apply_file_patch_at` to an explicit
/// `pkg_path.join(normalized)`. That avoids the classic
/// symlink-followed-by-write class of tar-extraction attacks at the
/// extraction step itself — the on-disk write site is the single,
/// hash-verified path inside `apply_file_patch_at`.
pub fn read_archive_to_map(archive_path: &Path) -> Result<HashMap<String, Vec<u8>>, ArchiveError> {
    // Open non-blockingly and require a regular file. A plain `open(2)` of a
    // FIFO planted at the archive path waits for a writer that may never
    // come — wedging the whole apply run before any parsing happens (the
    // caller only stats the path first, which a FIFO passes). `O_NONBLOCK`
    // has no effect on regular-file reads; the handle-based `is_file` guard
    // then rejects FIFOs/devices outright (mirrors
    // `compute_file_git_sha256` in file_hash.rs).
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(archive_path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(archive_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(ArchiveError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("archive {} is not a regular file", archive_path.display()),
        )));
    }
    let budget = ArchiveLimits::IN_MEMORY.budget(metadata.len());
    read_archive_from_reader(file, &budget, false, true)
}

/// [`read_archive_to_map`] over an in-memory `.tar.gz` — the same bomb caps,
/// entry-count cap and path-safety gate. For callers that must hash and
/// decode the SAME bytes (a committed artifact read once, so no swap between
/// the whole-file hash and the member check can go unnoticed).
pub fn read_archive_bytes_to_map(bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>, ArchiveError> {
    read_archive_from_reader(bytes, &budget_of(bytes), false, true)
}

/// What one read of the in-memory tarball `bytes` may inflate.
fn budget_of(bytes: &[u8]) -> Budget {
    ArchiveLimits::IN_MEMORY.budget(bytes.len() as u64)
}

/// Which limit the tarball `bytes` is past, in the words of
/// [`ArchiveError::TooLarge`]; `None` when it is within them all. For the
/// message of a caller that holds only a reader's routing tag.
pub(crate) fn limit_exceeded(bytes: &[u8]) -> Option<String> {
    let limit = |read: Option<ArchiveError>| match read {
        Some(ArchiveError::TooLarge(why)) => Some(why),
        _ => None,
    };
    // The decoder first: a member's header says how much the tarball
    // unpacks to. Then the check for a second entry, which reads on where
    // the decoder ends and can meet a limit there that the decoder does not.
    limit(read_archive_from_reader(bytes, &budget_of(bytes), false, false).err())
        .or_else(|| limit(non_canonical(bytes, &[]).err()))
}

/// [`read_archive_bytes_to_map`] that additionally refuses any archive an
/// npm-family installer (npm, pnpm, yarn, bun) would extract DIFFERENTLY
/// from how it decodes, so a member check over the decoded map is a check
/// over what gets installed. Those installers strip the first path segment
/// whatever it is, extract more entry types than `Regular` as files, and
/// let case-variant names overwrite each other on a case-insensitive
/// filesystem; the lenient decoder strips only a literal `package/`, keeps
/// `Regular` entries, and lets the last duplicate win. Strict mode fails
/// ([`ArchiveError::NonCanonical`]) when:
///
/// - an entry's path does not start with `package/`;
/// - an entry is anything but `Regular` or `Directory` (pax / GNU long-name
///   metadata headers are consumed or skipped);
/// - an entry name is not in [`canonical_member_key`]'s shape, or two
///   entries share a key (exact or ASCII-case-folded duplicates).
///
/// For re-verifying a COMMITTED artifact before it is reused unchanged.
pub fn read_archive_bytes_to_map_strict(
    bytes: &[u8],
) -> Result<HashMap<String, Vec<u8>>, ArchiveError> {
    read_archive_from_reader(bytes, &budget_of(bytes), true, true)
}

/// [`read_archive_bytes_to_map`] keyed the way npm-family installers
/// extract a tarball: the first path segment stripped whatever its name
/// (`package/`, `left-pad-1.3.0/` from `git archive --prefix`, a GitHub
/// release's `<repo>-<tag>/`), where the lenient decoder strips only a
/// literal `package/` (#1516). A member that two different roots both
/// spell is dropped: which one the installer keeps depends on archive
/// order, which the map does not record. Members directly at the archive
/// root (no first segment to strip) are dropped too.
pub(crate) fn read_archive_bytes_to_map_any_root(
    bytes: &[u8],
) -> Result<HashMap<String, Vec<u8>>, ArchiveError> {
    let raw = read_archive_from_reader(bytes, &budget_of(bytes), false, false)?;
    let mut out: HashMap<String, Vec<u8>> = HashMap::new();
    let mut ambiguous: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut roots: HashMap<String, String> = HashMap::new();
    for (path, data) in raw {
        let path = path.trim_start_matches("./");
        let Some((root, rest)) = path.split_once('/') else {
            continue;
        };
        let rest = rest.trim_start_matches('/');
        if rest.is_empty() || ambiguous.contains(rest) {
            continue;
        }
        match roots.get(rest) {
            Some(seen) if seen != root => {
                out.remove(rest);
                ambiguous.insert(rest.to_string());
            }
            _ => {
                roots.insert(rest.to_string(), root.to_string());
                out.insert(rest.to_string(), data);
            }
        }
    }
    Ok(out)
}

/// Why the npm tarball `bytes` is not in the canonical shape for `files`
/// (package-relative paths, as a patch record keys them), or `None` when
/// it is.
///
/// The decoder hashes the entries it reads. An installer (npm, pnpm, yarn,
/// bun) writes the entries it reads, and each reads a tarball its own way:
/// which gzip members, how far past the end-of-archive marker, which
/// header names an entry, where an entry's content ends. A tarball can so
/// hold the patched `package/index.js` where the decoder hashes it and
/// install the original. Shapes that did, with npm 11.19.1 and Yarn
/// 1.22.19 given the tarball as a `file:` dependency ("the second" is a
/// second entry for a patched file, which the decoder does not read):
///
/// | The second entry | npm installs | Yarn 1 installs |
/// |---|---|---|
/// | is under another top-level directory, a second spelling of the name, or a link by that name | the second | the second |
/// | follows one zero block | the second | the second |
/// | follows one zero block, behind a header whose checksum is no plain octal number | the second | the second |
/// | follows the end-of-archive marker, or is in a second gzip member | the first | the second |
/// | is in a second gzip member, the first having no marker | the second | the second |
/// | is named by a long name or PAX header without the ustar magic, or of an old type (`N`, `X`) | the second | the second (`X`: it fails) |
/// | is named by a PAX header with two `path` records, or an empty line before the `path` | the second | the second (empty line: the first) |
/// | is named by a PAX `path` and then a long name, or a global PAX `path` | the first | the second |
/// | is named by a long name with a global PAX header between the two | the second | the second |
/// | is in what a directory's header declares as its content | the second | the second |
/// | is written through a link: a link by another name, then a file by that name | the first | the second |
/// | is the only one under `package/`, the patched bytes being in an entry with no top-level directory | the second | nothing (it hangs) |
/// | is in what a header declares as content, by a size or behind a checksum with U+0085 before its digits | the second | the second (checksum: it fails) |
/// | is in the content of a file whose header has a link name, or a newline and text after the NUL where one would be | the second | the first |
///
/// pnpm 11.27.0 was given the tarballs of the last two rows: it installs
/// the second entry behind such a size, fails on such a checksum, and
/// installs the first where a file has a link name. It installs no
/// patched file whose own header has an empty name behind a PAX header
/// that names it, and with Yarn 1 puts a file elsewhere whose header has
/// a path prefix under the GNU magic.
///
/// Listing such shapes does not end, so the check states what a tarball
/// must be instead, and anything else is not canonical. The shape is what
/// the patch service serves and what `npm pack`, bsdtar, Python's
/// `tarfile` and `git archive` write:
///
/// 1. The file is one gzip stream and nothing after it.
/// 2. The tar stream is headers up to its first all-zero block and nothing
///    but zeros after it.
/// 3. Each header is a file, a directory or a link under `package/`; or a
///    header that names the entry directly after it, a PAX header (`x`) or
///    a GNU long name (`L`), in the one shape every reader reads alike
///    ([`Shape::header`]); or a global PAX header (`g`) that holds a
///    comment and nothing else. Each has a name of its own, the first
///    part of a split path only under the ustar magic, and a link name
///    only where it is a link; each of the three ends at its first NUL,
///    with nothing but NULs after it.
/// 4. The size and the checksum of a header are octal digits, then
///    spaces or NULs; a directory or link has no size, and a file is not
///    named as a directory (with a trailing slash).
/// 5. Each of `files` is named by one entry, a file; nothing but
///    directories is above it and nothing is beneath it. Names are
///    compared as the installers land them: `.`, `..` and empty segments
///    resolved, ASCII case folded.
/// 6. A link is the only entry at its path, and nothing is beneath it.
///
/// Up to the first zero block an entry that cannot be read fails the call,
/// as it fails the decoder. A tarball past a limit is
/// [`ArchiveError::TooLarge`] wherever the limit is met, never one whose
/// entries beyond the limit went unseen.
pub(crate) fn non_canonical(
    bytes: &[u8],
    files: &[String],
) -> Result<Option<String>, ArchiveError> {
    non_canonical_within(bytes, files, &budget_of(bytes))
}

/// [`non_canonical`] within `budget`.
fn non_canonical_within(
    bytes: &[u8],
    files: &[String],
    budget: &Budget,
) -> Result<Option<String>, ArchiveError> {
    let mut inflated = Bounded::new(flate2::bufread::GzDecoder::new(bytes), budget);
    let verdict = walk_canonical(&mut inflated, files, budget);
    within_budget(verdict, &inflated, budget)
}

/// The outcome of a walk over `inflated`, unless the walk met the budget:
/// that is the error, whatever the tar parser made of the failed read.
fn within_budget<T, R: Read>(
    walked: Result<T, ArchiveError>,
    inflated: &Bounded<R>,
    budget: &Budget,
) -> Result<T, ArchiveError> {
    match walked {
        Err(e) if e.is_too_large() => Err(e),
        _ if inflated.over() => Err(ArchiveError::TooLarge(budget.exceeded(Unpacked::Unknown))),
        walked => walked,
    }
}

/// Count one more entry of the archive against the entry limit.
fn count_entry(entry_count: &mut usize, budget: &Budget) -> Result<(), ArchiveError> {
    *entry_count += 1;
    let limits = budget.limits();
    if *entry_count > limits.max_entries {
        return Err(ArchiveError::TooLarge(limits.too_many_entries(None)));
    }
    Ok(())
}

/// The largest body of a header that names another entry that is read. A
/// real one is a path or a few records. npm passes over one larger than a
/// megabyte where the other readers apply it, so one past this is no shape
/// every reader reads alike.
const MAX_NAMING_BYTES: u64 = 64 * 1024;

/// The body of a header that names another entry; `None` past
/// [`MAX_NAMING_BYTES`].
fn naming_body<R: Read>(entry: &mut tar::Entry<'_, R>) -> std::io::Result<Option<Vec<u8>>> {
    let size = entry.size();
    if size > MAX_NAMING_BYTES {
        return Ok(None);
    }
    let mut body = Vec::with_capacity(size as usize);
    entry.read_to_end(&mut body)?;
    if body.len() as u64 != size {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some(body))
}

/// The name the body of a GNU long name gives, when every reader takes the
/// same one from it: the bytes up to the first NUL, and nothing but NULs
/// after them.
fn long_name(body: &[u8]) -> Option<Vec<u8>> {
    let end = body.iter().position(|b| *b == 0).unwrap_or(body.len());
    (end > 0 && body[end..].iter().all(|b| *b == 0)).then(|| body[..end].to_vec())
}

/// The records of the body of a PAX header, as `(key, value)`, when every
/// reader takes the same ones from it: the body is `<length> <key>=<value>`
/// lines and nothing else, each as long as it says and one line long. A
/// reader that splits the body at newlines (npm, this crate's) and one that
/// goes by the lengths (Yarn 1) then see the same records.
fn pax_records(mut body: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut records = Vec::new();
    while !body.is_empty() {
        let space = body.iter().position(|b| *b == b' ')?;
        let digits = &body[..space];
        if digits.first().is_none_or(|first| *first == b'0')
            || !digits.iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let length: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
        if length > body.len() {
            return None;
        }
        let (record, rest) = body.split_at(length);
        let pair = record.strip_suffix(b"\n")?.get(space + 1..)?;
        let equals = pair.iter().position(|b| *b == b'=')?;
        if equals == 0 || pair.contains(&b'\n') {
            return None;
        }
        records.push((&pair[..equals], &pair[equals + 1..]));
        body = rest;
    }
    Some(records)
}

/// What a PAX header gives the entry after it: its `path` and its `size`,
/// when it has one of each at most, and beside them only records of the
/// kinds writers write, which no reader unpacks the entry differently for.
fn pax_naming(records: &[(&[u8], &[u8])]) -> Option<Named> {
    let mut named = Named::default();
    for (key, value) in records {
        let usual = match *key {
            b"path" => !value.is_empty() && named.name.replace(value.to_vec()).is_none(),
            b"size" => {
                let bytes = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                let digits = value.iter().all(u8::is_ascii_digit);
                digits && bytes.is_some() && named.size.replace(bytes?).is_none()
            }
            b"linkpath" => {
                named.link = true;
                true
            }
            // What writers record beside them: whose the file is, when
            // it changed, its extended attributes. A record of another
            // kind may be one that a reader unpacks the entry differently
            // for, as a sparse file's are.
            key => {
                const KEPT: [&[u8]; 13] = [
                    b"uid",
                    b"gid",
                    b"uname",
                    b"gname",
                    b"mtime",
                    b"atime",
                    b"ctime",
                    b"comment",
                    b"SCHILY.dev",
                    b"SCHILY.ino",
                    b"SCHILY.nlink",
                    b"SCHILY.fflags",
                    b"LIBARCHIVE.creationtime",
                ];
                const KEPT_UNDER: [&[u8]; 3] =
                    [b"SCHILY.xattr.", b"LIBARCHIVE.xattr.", b"SCHILY.acl."];
                KEPT.contains(&key) || KEPT_UNDER.iter().any(|kind| key.starts_with(kind))
            }
        };
        if !usual {
            return None;
        }
    }
    Some(named)
}

/// Count the header `entry` of a raw read against the entry limit, as the
/// decoder counts: a header that names the entry after it is none to it.
fn count_header<R: Read>(
    entry: &tar::Entry<'_, R>,
    entry_count: &mut usize,
    budget: &Budget,
) -> Result<(), ArchiveError> {
    if matches!(entry.header().entry_type().as_byte(), b'L' | b'x') {
        return Ok(());
    }
    count_entry(entry_count, budget)
}

/// The name `name` as a reason shows it. What a tarball calls an entry is
/// its author's: up to 64 KiB of anything, a newline or a terminal escape
/// included. It is escaped as `{:?}` escapes it and cut at 120 characters.
fn shown(name: &[u8]) -> String {
    const MOST: usize = 120;
    let name = String::from_utf8_lossy(name);
    let mut shown: String = name
        .chars()
        .take(MOST)
        .flat_map(char::escape_debug)
        .collect();
    if name.chars().nth(MOST).is_some() {
        shown.push_str("...");
    }
    format!("`{shown}`")
}

/// What the header before an entry says of it.
#[derive(Default)]
struct Named {
    name: Option<Vec<u8>>,
    size: Option<u64>,
    /// It gives the entry a link name.
    link: bool,
}

/// What a walk of a tarball's headers has seen, for [`non_canonical`].
struct Shape {
    /// How many entries are at each patched file's path.
    written: HashMap<String, usize>,
    /// Each directory a patched file is in, with that file.
    above: HashMap<String, String>,
    /// The header that names the next entry, when the last one did.
    named: Option<Named>,
    /// The path of each link.
    links: std::collections::HashSet<String>,
    /// The path of each entry that is no link, and every directory above
    /// an entry: where a link cannot be.
    taken: std::collections::HashSet<String>,
}

/// The paths above `path`, nearest first: `a/b` and `a` for `a/b/c`.
fn above(path: &str) -> impl Iterator<Item = &str> {
    path.rmatch_indices('/').map(|(at, _)| &path[..at])
}

impl Shape {
    // Extractors normalize `..` as well as `.` and empty segments, so
    // `package/x/../index.js` lands on `index.js`. A `..` above the start
    // is dropped: what it would reach is outside the package either way.
    fn fold(path: &str) -> String {
        let mut segments: Vec<String> = Vec::new();
        for segment in path.split('/') {
            match segment {
                "" | "." => {}
                ".." => {
                    segments.pop();
                }
                _ => segments.push(segment.to_ascii_lowercase()),
            }
        }
        segments.join("/")
    }

    fn of(files: &[String]) -> Self {
        let written: HashMap<String, usize> = files
            .iter()
            .map(|file| (Self::fold(normalize_file_path(file)), 0))
            .collect();
        let above = written
            .keys()
            .flat_map(|file| above(file).map(move |dir| (dir.to_string(), file.clone())))
            .collect();
        Shape {
            written,
            above,
            named: None,
            links: Default::default(),
            taken: Default::default(),
        }
    }

    /// Take the next header of the tar stream, read raw, so that a header
    /// which names another entry comes as it is written. `Some` is why the
    /// tarball is not canonical.
    ///
    /// A header that names the entry after it is taken in one shape: a PAX
    /// header (`x`) or a GNU long name (`L`) with the ustar or GNU magic,
    /// which this crate's reader asks for before it applies one; no larger
    /// than [`MAX_NAMING_BYTES`]; a long name that ends at its first NUL
    /// ([`long_name`]); a PAX header of well-formed records
    /// ([`pax_records`]) with one `path` at most and a `size` that is the
    /// entry's own ([`pax_naming`]); and the entry directly after it, so
    /// no entry has two and nothing comes between. A global PAX header
    /// (`g`) is what `git archive` writes, a comment: Yarn 1 gives a `path`
    /// in one to an entry that has a PAX header of its own, and npm gives
    /// every entry its `size`.
    fn header<R: Read>(
        &mut self,
        entry: &mut tar::Entry<'_, R>,
    ) -> std::io::Result<Option<String>> {
        let header = entry.header();
        let flag = header.entry_type().as_byte();
        let block = header.as_bytes();
        // The size tells a reader where the next header is, and the
        // checksum whether this block is a header at all. Every writer
        // writes each as octal digits, then spaces or NULs, and every
        // reader reads that alike. In another form they differ: on the
        // bytes of a base-256 number, and on what is white space before
        // the digits (this crate's reader trims U+0085, which JavaScript's
        // `parseInt` takes for the end of the number).
        for (field, called) in [(&block[124..136], "size"), (&block[148..156], "checksum")] {
            let digits = field
                .iter()
                .take_while(|b| (b'0'..=b'7').contains(*b))
                .count();
            if digits == 0 || !field[digits..].iter().all(|b| matches!(b, b' ' | 0)) {
                return Ok(Some(format!(
                    "the {called} of {} is not written in octal",
                    shown(&entry.path_bytes())
                )));
            }
        }
        // pnpm ends its read at a block that starts with a NUL: the block
        // of zeros that ends an archive, and a header with no name too.
        if block[0] == 0 {
            return Ok(Some("a header has no name of its own".to_string()));
        }
        // The first part of a path that is split in two is a ustar field.
        // npm and this crate's reader take it under the ustar magic alone,
        // Yarn 1 and pnpm wherever its first byte is set.
        let ustar = header.as_ustar().is_some();
        if !ustar && block[345] != 0 {
            return Ok(Some(format!(
                "{} has the first part of a long name and not the ustar magic",
                shown(&entry.path_bytes())
            )));
        }
        // A name ends at its first NUL, and every writer fills its field
        // with NULs from there. npm takes what follows a newline after
        // that NUL for more of the name. The first part of a split path
        // is 155 bytes, or 130 and two times after them where the 131st
        // byte is a NUL.
        let padded = |field: &[u8]| {
            let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
            field[end..].iter().all(|b| *b == 0)
        };
        let first_part = match (ustar, block[475]) {
            (false, _) => &block[345..346],
            (true, 0) => &block[345..476],
            (true, _) => &block[345..500],
        };
        if !padded(&block[..100]) || !padded(&block[157..257]) || !padded(first_part) {
            return Ok(Some(format!(
                "{} has bytes after the end of a name",
                shown(&entry.path_bytes())
            )));
        }
        // A link name on what is no link: npm takes the header for no
        // entry at all, and reads what follows it as headers.
        if !matches!(flag, b'1' | b'2') && block[157] != 0 {
            return Ok(Some(format!(
                "{} has a link name and is no link",
                shown(&entry.path_bytes())
            )));
        }
        if !matches!(flag, b'L' | b'x' | b'g') {
            return self.entry(entry, flag);
        }
        let magic = header.as_ustar().is_some() || header.as_gnu().is_some();
        let kind = match flag {
            b'L' => "a long name",
            b'x' => "a PAX header",
            _ => "a global PAX header",
        };
        if self.named.is_some() {
            return Ok(Some(format!(
                "{kind} follows a header that names an entry, where that entry must be"
            )));
        }
        let Some(body) = naming_body(entry)? else {
            return Ok(Some(format!("{kind} is larger than 64 KiB")));
        };
        let named = match flag {
            b'g' => {
                let comment = pax_records(&body)
                    .is_some_and(|records| records.iter().all(|(key, _)| *key == b"comment"));
                return Ok((!comment).then(|| format!("{kind} holds more than a comment")));
            }
            _ if !magic => {
                return Ok(Some(format!(
                    "{kind} has neither the ustar nor the GNU magic"
                )))
            }
            b'L' => long_name(&body).map(|name| Named {
                name: Some(name),
                ..Named::default()
            }),
            _ => pax_records(&body).as_deref().and_then(pax_naming),
        };
        match named {
            Some(named) => {
                self.named = Some(named);
                Ok(None)
            }
            None => Ok(Some(format!("{kind} is not in its usual shape"))),
        }
    }

    /// Take the entry `entry`, under the name the header before it gives
    /// it, or its own. `Some` is why the tarball is not canonical.
    fn entry<R: Read>(
        &mut self,
        entry: &tar::Entry<'_, R>,
        flag: u8,
    ) -> std::io::Result<Option<String>> {
        #[derive(PartialEq)]
        enum Kind {
            File,
            Directory,
            Link,
        }
        let header = entry.header();
        let named = self.named.take().unwrap_or_default();
        let name = named
            .name
            .unwrap_or_else(|| entry.path_bytes().into_owned());
        let shown = shown(&name);
        let kind = match flag {
            b'0' | 0 => Kind::File,
            b'5' => Kind::Directory,
            b'1' | b'2' => Kind::Link,
            flag => {
                return Ok(Some(format!(
                    "{shown} is an entry of type `{}`, which is no file, directory or link",
                    flag.escape_ascii()
                )))
            }
        };
        let size = header.entry_size()?;
        // Read raw, the entry is as long as its own header says. A PAX
        // size that says otherwise moves where a reader that applies it
        // looks for the next header.
        if named.size.is_some_and(|pax| pax != size) {
            return Ok(Some(format!(
                "the PAX header before {shown} gives it another size than its own header"
            )));
        }
        if named.link && kind != Kind::Link {
            return Ok(Some(format!(
                "the PAX header before {shown} gives it a link name, and it is no link"
            )));
        }
        // npm and Yarn 1 read no content after a directory, whatever size
        // its header declares, and take a file named as a directory for
        // one: what follows is read as headers, which this crate's reader
        // skips as content.
        if kind != Kind::File && size != 0 {
            return Ok(Some(format!("{shown} is a directory or link with content")));
        }
        if kind == Kind::File && name.ends_with(b"/") {
            return Ok(Some(format!("the file {shown} is named as a directory")));
        }
        // The decoder reads what is under `package/`. The installers drop
        // the first segment whatever it is, and an entry that has none.
        let inside = match name.strip_prefix(b"package") {
            Some(rest) if rest.is_empty() || rest.starts_with(b"/") => rest,
            _ => return Ok(Some(format!("{shown} is not under `package/`"))),
        };
        let path = Self::fold(&String::from_utf8_lossy(inside).replace('\\', "/"));
        if path.is_empty() {
            // `package/` itself.
            return Ok((kind != Kind::Directory)
                .then(|| format!("{shown} is no directory, where `package/` must be")));
        }
        // The same name as the installers land it, for the reasons below.
        let at = self::shown(path.as_bytes());

        // Each patched file is one entry.
        let patched = self.written.get_mut(&path).map(|count| {
            *count += 1;
            *count
        });
        if patched.is_some_and(|count| count > 1) {
            return Ok(Some(format!("more than one entry is written to {at}")));
        }

        // A link is alone at its path: an installer that extracts links
        // (Yarn 1) writes a later entry of that name through the link, onto
        // whatever it points at.
        let beneath_link = above(&path).find(|dir| self.links.contains(*dir));
        if let Some(link) = beneath_link {
            return Ok(Some(format!(
                "{at} is beneath the link {}",
                self::shown(link.as_bytes())
            )));
        }
        let alone = match kind {
            Kind::Link => !self.taken.contains(&path) && self.links.insert(path.clone()),
            _ => !self.links.contains(&path),
        };
        if !alone {
            return Ok(Some(format!(
                "a link is not the only entry at {at}, or has entries beneath it"
            )));
        }
        if kind != Kind::Link {
            self.taken.insert(path.clone());
        }
        for dir in above(&path) {
            if !self.taken.insert(dir.to_string()) {
                break;
            }
        }

        // And that one entry is a file, with directories above it and
        // nothing beneath it.
        if patched.is_some() {
            return Ok((kind != Kind::File).then(|| format!("{at} is no file")));
        }
        if let Some(file) = above(&path).find(|dir| self.written.contains_key(*dir)) {
            return Ok(Some(format!(
                "{at} is beneath the file {}",
                self::shown(file.as_bytes())
            )));
        }
        if kind != Kind::Directory {
            if let Some(file) = self.above.get(&path) {
                return Ok(Some(format!(
                    "{at} is no directory, where a directory of {} must be",
                    self::shown(file.as_bytes())
                )));
            }
        }
        Ok(None)
    }
}

/// [`non_canonical`] over the tar stream `inflated`.
fn walk_canonical(
    inflated: &mut Bounded<flate2::bufread::GzDecoder<&[u8]>>,
    files: &[String],
    budget: &Budget,
) -> Result<Option<String>, ArchiveError> {
    let mut shape = Shape::of(files);
    let mut entry_count: usize = 0;
    {
        // To the first zero block: what the decoder reads, so an entry
        // that cannot be read fails the check.
        let mut tar = Archive::new(&mut *inflated);
        for entry in tar.entries()?.raw(true) {
            let mut entry = entry?;
            count_header(&entry, &mut entry_count, budget)?;
            if let Some(why) = shape.header(&mut entry)? {
                return Ok(Some(why));
            }
        }
    }
    if shape.named.is_some() {
        return Ok(Some(
            "a header that names an entry has no entry after it".to_string(),
        ));
    }
    // After that block the installers do not agree on where a tarball
    // ends: npm reads on past one zero block and Yarn 1 past any number,
    // each by its own reading of a header. So nothing but zeros may follow,
    // to the end of the gzip stream.
    let mut block = [0u8; 16 * 1024];
    loop {
        let read = match inflated.read(&mut block) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if block[..read].iter().any(|byte| *byte != 0) {
            return Ok(Some(
                "something other than zeros follows the end of the archive".to_string(),
            ));
        }
    }
    // And the gzip stream is the whole file: a gunzip reads a second
    // stream after the first as more of the same tarball. The decoder took
    // its input up to the end of the stream's trailer and no further.
    if !inflated.inner_mut().get_ref().is_empty() {
        return Ok(Some("bytes follow the gzip stream".to_string()));
    }
    Ok(None)
}

/// Read a source distribution without npm's `package/` prefix convention.
/// Uses the same strict member checks and decompression limits.
pub(crate) fn read_sdist_tar_bytes_to_map_strict(
    bytes: &[u8],
) -> Result<HashMap<String, Vec<u8>>, ArchiveError> {
    read_archive_from_reader(bytes, &budget_of(bytes), true, false)
}

/// The shared decoder behind [`read_archive_to_map`] and
/// [`read_archive_bytes_to_map`]: gunzip → tar walk with every cap and the
/// post-normalization path-safety gate (plus the canonical-shape gate when
/// `strict`). `budget` is what the gzip layer may inflate, for the archive
/// `reader` holds.
fn read_archive_from_reader<R: Read>(
    reader: R,
    budget: &Budget,
    strict: bool,
    strip_package_prefix: bool,
) -> Result<HashMap<String, Vec<u8>>, ArchiveError> {
    // Hard-cap decompressed bytes to defuse gzip / tar bombs. The first
    // byte past the budget fails the read, and the walk with it: a reader
    // that only stopped there would hand the tar parser an end of input,
    // which between two entries reads as the end of the archive.
    let mut inflated = Bounded::new(GzDecoder::new(reader), budget);
    let members = members_of_tar(&mut inflated, budget, strict, strip_package_prefix);
    within_budget(members, &inflated, budget)
}

/// [`read_archive_from_reader`] over the tar stream `inflated`.
fn members_of_tar<R: Read>(
    inflated: R,
    budget: &Budget,
    strict: bool,
    strip_package_prefix: bool,
) -> Result<HashMap<String, Vec<u8>>, ArchiveError> {
    let mut tar = Archive::new(inflated);

    let mut out: HashMap<String, Vec<u8>> = HashMap::new();
    // Strict mode: canonical keys of every file / directory seen.
    let mut file_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut dir_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut entry_count: usize = 0;
    for entry in tar.entries()? {
        let mut entry = entry?;

        count_entry(&mut entry_count, budget)?;

        let entry_type = entry.header().entry_type();
        if strict {
            use tar::EntryType;
            let is_meta = matches!(
                entry_type,
                EntryType::XGlobalHeader
                    | EntryType::XHeader
                    | EntryType::GNULongName
                    | EntryType::GNULongLink
            );
            if !is_meta {
                let raw = entry.path()?.to_string_lossy().to_string();
                let is_dir = entry_type == EntryType::Directory;
                if !(entry_type == EntryType::Regular || is_dir) {
                    return Err(ArchiveError::NonCanonical(raw));
                }
                // The installers strip the FIRST segment whatever it is;
                // only `package/` maps onto the decoded key space.
                let stripped = if !strip_package_prefix {
                    if raw.starts_with(['/', '\\']) || !is_safe_relative_subpath(&raw) {
                        return Err(ArchiveError::UnsafePath(raw));
                    }
                    Some(raw.as_str())
                } else if is_dir && raw.trim_end_matches('/') == "package" {
                    None
                } else if let Some(rest) = raw.strip_prefix("package/") {
                    Some(rest)
                } else {
                    return Err(ArchiveError::NonCanonical(raw));
                };
                if let Some(rest) = stripped {
                    let Some(key) = canonical_member_key(rest) else {
                        return Err(ArchiveError::NonCanonical(raw));
                    };
                    let collides = if is_dir {
                        file_keys.contains(&key)
                    } else {
                        dir_keys.contains(&key) || !file_keys.insert(key.clone())
                    };
                    if collides {
                        return Err(ArchiveError::NonCanonical(raw));
                    }
                    if is_dir {
                        dir_keys.insert(key);
                    }
                }
            }
        }

        // Only regular files. Skip directories, symlinks, hardlinks, etc.
        if entry_type != tar::EntryType::Regular {
            continue;
        }

        let path = entry.path()?;
        let path_str = path.to_string_lossy().to_string();

        // Strip the `package/` prefix BEFORE validating, so the path we
        // check is the exact one that gets joined onto `pkg_path`
        // downstream. Validating the raw, pre-strip path is unsafe: an
        // entry like `package//etc/passwd` looks harmless before stripping
        // (no leading separator, and the `//` collapses so there's no `..`
        // component), but `strip_prefix("package/")` turns it into the
        // absolute path `/etc/passwd`. `Path::join` resolves an absolute
        // right-hand side by discarding the base, so that would escape the
        // package directory entirely. Always validate post-normalization.
        let normalized = if strip_package_prefix {
            normalize_file_path(&path_str)
        } else {
            &path_str
        }
        .to_string();
        let normalized_path = Path::new(&normalized);

        // This is THE path-safety chokepoint for archive entries (see the
        // module note): every entry must be a *relative* path that stays
        // strictly inside the package directory. The bytes are later joined
        // onto `pkg_path` and written, so anything that escapes here escapes
        // for real. `is_safe_relative_subpath` (apply.rs) rejects the hazards
        // shared with manifest keys: empty paths, NUL bytes, absolute paths,
        // and any component that isn't a plain name or `.` — which covers
        // `..` parent traversal, root components, and Windows drive prefixes
        // such as `C:foo` (`Component::Prefix`). Archive entries need two
        // extra rejections on top:
        //
        //  - Leading `/` or `\` by raw byte. `Path::is_absolute()` is
        //    platform-aware: on Windows it needs a drive/UNC prefix, so
        //    `/etc/passwd` is NOT "absolute" there and would slip through; on
        //    Unix a leading `\` is an ordinary char. Checking the raw leading
        //    byte rejects both POSIX- and Windows-style root-relative paths
        //    on every platform.
        //  - Paths with no real segment: "" (e.g. a raw entry named
        //    `package/`), `.`, and `./` all collapse to the package directory
        //    *itself* (`pkg_path.join("")` == `pkg_path`), so a write would
        //    target the directory, not a file inside it.
        use std::path::Component;
        let leading_separator = normalized
            .as_bytes()
            .first()
            .is_some_and(|b| *b == b'/' || *b == b'\\');
        let has_real_segment = normalized_path
            .components()
            .any(|c| matches!(c, Component::Normal(_)));
        if leading_separator || !has_real_segment || !is_safe_relative_subpath(&normalized) {
            return Err(ArchiveError::UnsafePath(path_str));
        }

        // The header-declared size is attacker-controlled. Reject a
        // member that does not fit in what is left of the archive's budget
        // *before* reading it: what a header may claim is bounded by the
        // budget, and so by the archive's own size. The buffer is then
        // grown as the content arrives ([`read_member`]).
        let size = entry.size();
        let unpacked = entry.raw_file_position();
        if size > budget.bytes().saturating_sub(unpacked) {
            return Err(ArchiveError::TooLarge(
                budget.exceeded(Unpacked::AtLeast(unpacked.saturating_add(size))),
            ));
        }

        // The installers drop the first path segment of every entry,
        // whatever it is, and an entry that has none. Only what is under
        // `package/` lands where this map keys it, so nothing else is read
        // into it: an entry named `lib/util.js` or `index.js`, keyed as it
        // is named, would stand in for `package/lib/util.js` or
        // `package/index.js`, where no installer writes it.
        if strip_package_prefix && !path_str.starts_with("package/") {
            continue;
        }

        out.insert(normalized, read_member(&mut entry, size)?);
    }

    Ok(out)
}

/// What is reserved for a member before any of its content is read.
const MEMBER_FIRST_RESERVE: usize = 128 * 1024;

/// Up to `size` bytes of a member, from `entry`; fewer when the input ends
/// first, which the walk then finds at the next header.
///
/// The size comes from the member's header, its author's claim, and is
/// within what is left of the archive's budget: up to 512 MiB, for an
/// archive of five megabytes. So the buffer is not reserved in one piece on
/// that claim. It starts at [`MEMBER_FIRST_RESERVE`] and doubles as the
/// content arrives, up to `size` and never past it, and a reservation the
/// machine cannot make is [`ArchiveError::TooLarge`], where
/// `Vec::with_capacity` aborts the process.
fn read_member(entry: &mut impl Read, size: u64) -> Result<Vec<u8>, ArchiveError> {
    use crate::patch::archive_limits::no_memory_for;
    let no_memory = || ArchiveError::TooLarge(no_memory_for(size));
    let wanted = usize::try_from(size).map_err(|_| no_memory())?;
    let mut bytes: Vec<u8> = Vec::new();
    while bytes.len() < wanted {
        let held = bytes.len();
        let more = (wanted - held).min(held.max(MEMBER_FIRST_RESERVE));
        bytes.try_reserve_exact(more).map_err(|_| no_memory())?;
        bytes.resize(held + more, 0);
        let mut filled = held;
        while filled < bytes.len() {
            match entry.read(&mut bytes[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        let ended = filled < bytes.len();
        bytes.truncate(filled);
        if ended {
            break;
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::archive_limits::noise;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use tar::Builder;

    fn write_archive(path: &Path, entries: &[(&str, &[u8])]) {
        let file = std::fs::File::create(path).unwrap();
        let gz = GzEncoder::new(file, Compression::default());
        let mut builder = Builder::new(gz);
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    fn write_archive_with_symlink(path: &Path, link_name: &str, target: &str) {
        let file = std::fs::File::create(path).unwrap();
        let gz = GzEncoder::new(file, Compression::default());
        let mut builder = Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_link(&mut header, link_name, target).unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn test_read_archive_basic() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_archive(
            &archive,
            &[
                ("package/index.js", b"patched index"),
                ("package/lib/util.js", b"patched util"),
            ],
        );

        let map = read_archive_to_map(&archive).unwrap();
        assert_eq!(map.len(), 2);
        // The "package/" prefix is stripped.
        assert_eq!(map.get("index.js").unwrap(), b"patched index");
        assert_eq!(map.get("lib/util.js").unwrap(), b"patched util");
    }

    /// The installers drop the first segment of an entry's path whatever
    /// it is, and an entry that has none: `lib/util.js` is installed as
    /// `util.js`, and `index.js` at the root is not installed. The decoder
    /// used to key both as they are named, where they stood in for
    /// `package/lib/util.js` and `package/index.js`: a tarball held the
    /// original file under `package/` and the patched bytes beside it, and
    /// the patched bytes were what got hashed. Only what is under
    /// `package/` is read.
    #[test]
    fn the_decoder_reads_only_what_is_under_package() {
        let original = raw_tar(&[
            ("package/index.js", FILE, b"original"),
            ("package/lib/util.js", FILE, b"original"),
        ]);
        for beside in [
            raw_tar(&[("index.js", FILE, b"patched")]),
            raw_tar(&[("lib/util.js", FILE, b"patched")]),
            raw_tar(&[("./index.js", FILE, b"patched")]),
            raw_tar(&[("other/index.js", FILE, b"patched")]),
            raw_tar(&[("PACKAGE/index.js", FILE, b"patched")]),
            raw_tar(&[("packages/index.js", FILE, b"patched")]),
        ] {
            let tgz = gzip(&[&original[..], &beside, &[0u8; 1024]].concat());
            let map = read_archive_bytes_to_map(&tgz).unwrap();
            assert_eq!(map.len(), 2, "{:?}", map.keys());
            assert_eq!(map["index.js"], b"original");
            assert_eq!(map["lib/util.js"], b"original");
        }
        // An entry that is left out is still held to the path-safety gate
        // and to the limits.
        let unsafe_path = gzip(&[&original[..], &raw_tar(&[("../x.js", FILE, b"x")])].concat());
        assert!(matches!(
            read_archive_bytes_to_map(&unsafe_path),
            Err(ArchiveError::UnsafePath(_))
        ));
        let claim = gzip(&[&original[..], &raw_entry(b"big.bin", 1 << 30, b"tiny")].concat());
        assert!(too_large(read_archive_bytes_to_map(&claim)).starts_with("it unpacks to at least"));
        // A source distribution is read without the prefix: nothing of
        // this applies to it.
        let sdist = raw_tar_gz(&[("six-1.16.0/six.py", FILE, b"x")]);
        assert_eq!(
            read_sdist_tar_bytes_to_map_strict(&sdist).unwrap()["six-1.16.0/six.py"],
            b"x"
        );
    }

    /// Craft a single-entry ustar archive with `name` written verbatim
    /// into the header, bypassing the writer-side path validation that
    /// rejects absolute paths and `..`. This lets us exercise the
    /// defense-in-depth check inside [`read_archive_to_map`].
    fn write_raw_archive(path: &Path, name: &[u8], data: &[u8]) {
        write_raw_tar_gz(path, &[raw_entry(name, data.len() as u64, data)]);
    }

    /// The in-memory reader decodes exactly what the path reader decodes and
    /// keeps the same path-safety gate (it is the same core).
    #[test]
    fn test_read_archive_bytes_matches_path_reader_and_gate() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_archive(
            &archive,
            &[("package/index.js", b"hello"), ("package/lib/a.js", b"a")],
        );
        let bytes = std::fs::read(&archive).unwrap();
        assert_eq!(
            read_archive_bytes_to_map(&bytes).unwrap(),
            read_archive_to_map(&archive).unwrap()
        );

        let bad = dir.path().join("bad.tar.gz");
        write_raw_archive(&bad, b"/etc/passwd", b"evil");
        let bytes = std::fs::read(&bad).unwrap();
        assert!(matches!(
            read_archive_bytes_to_map(&bytes),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(read_archive_bytes_to_map(b"not a gzip").is_err());
    }

    #[test]
    fn test_read_archive_rejects_absolute_paths() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_raw_archive(&archive, b"/etc/passwd", b"evil");

        let err = read_archive_to_map(&archive).unwrap_err();
        assert!(matches!(err, ArchiveError::UnsafePath(_)));
    }

    #[test]
    fn test_read_archive_rejects_backslash_absolute_paths() {
        // Tar entries with a leading backslash must also be rejected so
        // the guard behaves consistently across POSIX and Windows.
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_raw_archive(&archive, b"\\Windows\\System32\\evil.dll", b"evil");

        let err = read_archive_to_map(&archive).unwrap_err();
        assert!(matches!(err, ArchiveError::UnsafePath(_)));
    }

    #[test]
    fn test_read_archive_rejects_double_slash_package_escape() {
        // Validation must run on the POST-strip path: `package//etc/passwd`
        // strips to the absolute `/etc/passwd` (see `read_archive_from_reader`).
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_raw_archive(&archive, b"package//etc/passwd", b"evil");

        let err = read_archive_to_map(&archive).unwrap_err();
        assert!(
            matches!(err, ArchiveError::UnsafePath(_)),
            "double-slash package escape must be rejected, got {err:?}"
        );
    }

    #[test]
    fn test_read_archive_rejects_package_prefixed_backslash_escape() {
        // Sibling of the double-slash case: stripping `package/` from
        // `package/\evil` leaves `\evil`, a Windows root-relative path the
        // leading-separator guard must catch post-normalization.
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_raw_archive(&archive, b"package/\\evil", b"evil");

        let err = read_archive_to_map(&archive).unwrap_err();
        assert!(
            matches!(err, ArchiveError::UnsafePath(_)),
            "package-prefixed backslash escape must be rejected, got {err:?}"
        );
    }

    #[test]
    fn test_read_archive_rejects_package_prefixed_parent_traversal() {
        // A `..` that survives the `package/` strip must still be rejected
        // now that validation happens after normalization.
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_raw_archive(&archive, b"package/../../etc/passwd", b"evil");

        let err = read_archive_to_map(&archive).unwrap_err();
        assert!(
            matches!(err, ArchiveError::UnsafePath(_)),
            "package-prefixed parent traversal must be rejected, got {err:?}"
        );
    }

    #[test]
    fn test_read_archive_rejects_parent_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_raw_archive(&archive, b"../../etc/passwd", b"evil");

        let err = read_archive_to_map(&archive).unwrap_err();
        assert!(matches!(err, ArchiveError::UnsafePath(_)));
    }

    #[test]
    fn test_read_archive_rejects_empty_normalized_path() {
        // A raw regular-file entry named `package/` normalizes to "" — which
        // resolves to the package directory itself (`pkg_path.join("")` ==
        // `pkg_path`). Such an entry must be rejected, not handed downstream
        // as a writable "file".
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_raw_archive(&archive, b"package/", b"evil");

        let err = read_archive_to_map(&archive).unwrap_err();
        assert!(
            matches!(err, ArchiveError::UnsafePath(_)),
            "empty normalized path must be rejected, got {err:?}"
        );
    }

    #[test]
    fn test_read_archive_rejects_curdir_only_path() {
        // `.` (and `./`) name no file — they collapse to the package
        // directory. They have a CurDir component but no Normal component,
        // so the "must contain a real segment" rule must reject them.
        let dir = tempfile::tempdir().unwrap();
        for name in [&b"."[..], &b"./"[..]] {
            let archive = dir.path().join("arc.tar.gz");
            write_raw_archive(&archive, name, b"evil");
            let err = read_archive_to_map(&archive).unwrap_err();
            assert!(
                matches!(err, ArchiveError::UnsafePath(_)),
                "curdir-only path {:?} must be rejected, got {err:?}",
                String::from_utf8_lossy(name)
            );
        }
    }

    /// Build one 512-byte ustar header block for `name`/`typeflag`/`size`.
    fn ustar_block(name: &[u8], typeflag: u8, size: u64) -> [u8; 512] {
        let mut block = [0u8; 512];
        let copy_len = name.len().min(100);
        block[..copy_len].copy_from_slice(&name[..copy_len]);
        block[100..108].copy_from_slice(b"0000644\0");
        let size_str = format!("{:011o}", size);
        block[124..135].copy_from_slice(size_str.as_bytes());
        block[135] = 0;
        block[136..147].copy_from_slice(b"00000000000");
        block[147] = 0;
        block[156] = typeflag;
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        block[148..156].fill(b' ');
        let sum: u32 = block.iter().map(|&b| b as u32).sum();
        let sum_str = format!("{:06o}\0 ", sum);
        block[148..156].copy_from_slice(sum_str.as_bytes());
        block
    }

    /// Write a `.tar.gz` whose single regular-file entry carries `long_name`
    /// via a GNU `././@LongLink` (typeflag `L`) pseudo-entry. This is the only
    /// way to smuggle bytes a plain ustar name field can't hold — notably an
    /// embedded NUL (the ustar name field is NUL-terminated).
    fn write_gnu_longname_archive(path: &Path, long_name: &[u8], data: &[u8]) {
        // GNU long-name body = the name plus a single trailing NUL (the tar
        // reader trims exactly one trailing NUL, preserving any embedded ones).
        let mut lname = long_name.to_vec();
        lname.push(0);
        let mut long_link = Vec::new();
        long_link.extend_from_slice(&ustar_block(b"././@LongLink", b'L', lname.len() as u64));
        long_link.extend_from_slice(&lname);
        let pad = (512 - (lname.len() % 512)) % 512;
        long_link.extend(std::iter::repeat_n(0u8, pad));
        // The real entry. Its own name field is a harmless placeholder; the
        // preceding long-name entry overrides it.
        let real = raw_entry(b"placeholder", data.len() as u64, data);
        write_raw_tar_gz(path, &[long_link, real]);
    }

    #[test]
    fn test_read_archive_rejects_nul_byte_path() {
        // A plain ustar name field is NUL-terminated, so an embedded NUL can
        // only reach the validator through a GNU long-name entry. `safe\0evil`
        // is a single path component (no `/`, no `..`, not absolute) — so it
        // is ONLY rejectable by the explicit NUL guard inside
        // `is_safe_relative_subpath`. Refuse the OsStr/C-string truncation
        // ambiguity outright.
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_gnu_longname_archive(&archive, b"safe\0evil.txt", b"evil");

        let err = read_archive_to_map(&archive).unwrap_err();
        assert!(
            matches!(err, ArchiveError::UnsafePath(_)),
            "embedded-NUL long-name path must be rejected, got {err:?}"
        );
    }

    #[test]
    fn test_read_archive_accepts_gnu_longname_without_nul() {
        // Sanity check that the long-name machinery itself works (so the NUL
        // test above isn't vacuously passing because long names are dropped).
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        let long = format!("package/{}.js", "a".repeat(120));
        write_gnu_longname_archive(&archive, long.as_bytes(), b"ok");

        let map = read_archive_to_map(&archive).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map.values().next().map(|v| v.as_slice()), Some(&b"ok"[..]));
    }

    #[test]
    fn test_read_archive_accepts_curdir_prefixed_real_path() {
        // The hardening must NOT over-reject: a leading `./` in front of a
        // real segment is a legitimate relative path and must still pass.
        // Use the raw writer so the literal `./` reaches the validator (the
        // tar `Builder` would otherwise normalize the prefix away).
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_raw_archive(&archive, b"package/./lib/util.js", b"ok");

        let map = read_archive_to_map(&archive).unwrap();
        // The entry survives validation (the `./` segment is preserved in the
        // key, matching the existing non-canonicalizing behavior).
        assert_eq!(map.len(), 1, "curdir-prefixed real path must be accepted");
        assert_eq!(
            map.get("./lib/util.js").map(Vec::as_slice),
            Some(&b"ok"[..])
        );

        // The same in front of the archive's first segment: accepted, and
        // not under `package/`.
        write_raw_archive(&archive, b"./lib/util.js", b"ok");
        assert!(read_archive_to_map(&archive).unwrap().is_empty());
    }

    /// A FIFO planted at the archive path must be rejected promptly with an
    /// error, not block forever. A plain `open(2)` with `O_RDONLY` on a FIFO
    /// waits for a writer that may never come, and the caller
    /// (`load_archive_if_present`) only stats the path before calling — a stat
    /// a FIFO passes — so without a non-blocking open the whole apply run
    /// wedges before any parsing or validation runs.
    #[cfg(unix)]
    #[test]
    fn test_read_archive_rejects_fifo_without_hanging() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("arc.tar.gz");

        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo must be runnable");
        assert!(status.success(), "mkfifo failed");

        let (tx, rx) = std::sync::mpsc::channel();
        let fifo_for_thread = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_archive_to_map(&fifo_for_thread));
        });

        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(result) => {
                let err = result.expect_err("FIFO archive must be rejected, never parsed");
                assert!(
                    matches!(
                        &err,
                        ArchiveError::Io(e) if e.kind() == std::io::ErrorKind::InvalidInput
                    ),
                    "expected InvalidInput for FIFO archive, got {err:?}"
                );
            }
            Err(_) => {
                // The open is wedged in the spawned thread; connect a writer
                // to release it so this test can FAIL instead of hanging the
                // whole suite.
                let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
                panic!("reading a FIFO archive must error promptly, not hang");
            }
        }
    }

    #[test]
    fn test_read_archive_skips_non_regular_entries() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("arc.tar.gz");
        write_archive_with_symlink(&archive, "link", "target");
        // Symlink entries should be silently skipped.
        let map = read_archive_to_map(&archive).unwrap();
        assert!(map.is_empty());
    }

    #[test]
    fn test_read_archive_missing_file() {
        let result = read_archive_to_map(Path::new("/nonexistent/archive.tar.gz"));
        assert!(result.is_err());
    }

    #[test]
    fn test_read_archive_corrupt_gzip() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("bogus.tar.gz");
        std::fs::write(&archive, b"not actually gzipped").unwrap();
        let result = read_archive_to_map(&archive);
        assert!(result.is_err());
    }

    #[test]
    #[allow(clippy::needless_borrows_for_generic_args)]
    fn test_round_trip_via_builder() {
        // Confirms the helpers used to write tests actually work end-to-end.
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("rt.tar.gz");
        let original: &[u8] = b"hello world";
        write_archive(&archive, &[("package/only.txt", original)]);
        let map = read_archive_to_map(&archive).unwrap();
        assert_eq!(map.get("only.txt").map(|v| v.as_slice()), Some(original));
    }

    // ── Bomb defense tests ─────────────────────────────────────────────

    /// Build a raw tar entry whose header advertises a (potentially
    /// fake) `declared_size`, followed by `data` padded to the next 512
    /// boundary. Used to forge size-mismatched entries the writer would
    /// normally refuse.
    fn raw_entry(name: &[u8], declared_size: u64, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ustar_block(name, b'0', declared_size));
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    /// Gzip the concatenated raw `entries` plus the two zero blocks that
    /// mark end-of-archive, and write the result to `path`.
    fn write_raw_tar_gz(path: &Path, entries: &[Vec<u8>]) {
        let mut tar_bytes = Vec::new();
        for e in entries {
            tar_bytes.extend_from_slice(e);
        }
        tar_bytes.extend([0u8; 1024]);
        let file = std::fs::File::create(path).unwrap();
        let mut gz = GzEncoder::new(file, Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap();
    }

    /// The raw `entries` (name, ustar type flag, data) as a tar stream,
    /// without the end-of-archive marker.
    fn raw_tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        for (name, kind, data) in entries {
            tar_bytes.extend_from_slice(&ustar_block(name.as_bytes(), *kind, data.len() as u64));
            tar_bytes.extend_from_slice(data);
            tar_bytes.extend(std::iter::repeat_n(0u8, (512 - (data.len() % 512)) % 512));
        }
        tar_bytes
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(bytes).unwrap();
        gz.finish().unwrap()
    }

    /// The raw `entries` (name, ustar type flag, data) as a `.tar.gz`.
    fn raw_tar_gz(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut tar_bytes = raw_tar(entries);
        tar_bytes.extend([0u8; 1024]);
        gzip(&tar_bytes)
    }

    const FILE: u8 = b'0';
    const DIR: u8 = b'5';
    const MIB: usize = 1024 * 1024;

    /// A budget of exactly `inflated` bytes, whatever the archive's size.
    fn budget(inflated: u64) -> Budget {
        ArchiveLimits {
            max_entries: 1000,
            max_inflated_bytes: inflated,
            max_inflate_ratio: 1,
            ratio_floor_bytes: inflated,
        }
        .budget(0)
    }

    fn too_large(result: Result<impl std::fmt::Debug, ArchiveError>) -> String {
        match result {
            Err(ArchiveError::TooLarge(why)) => why,
            other => panic!("expected ArchiveError::TooLarge, got {other:?}"),
        }
    }

    /// The limits were 64 MiB unpacked, 16 MiB for one member and 10,000
    /// entries. A package past each of them is read, as long as it is as
    /// large on disk as an honest one.
    #[test]
    fn a_tarball_past_the_old_limits_is_read() {
        let big = vec![0u8; 40 * MIB];
        let filler = noise(MIB);
        let tgz = raw_tar_gz(&[
            ("package/index.js", FILE, b"patched"),
            // One member of 40 MiB, then 80 MiB in all.
            ("package/a.node", FILE, &big),
            ("package/b.node", FILE, &big),
            ("package/filler.bin", FILE, &filler),
        ]);
        assert!(tgz.len() > MIB && tgz.len() < 2 * MIB, "{}", tgz.len());
        let map = read_archive_bytes_to_map(&tgz).unwrap();
        assert_eq!(map.len(), 4);
        assert_eq!(map["index.js"], b"patched");
        assert_eq!(map["a.node"].len(), 40 * MIB);
        assert_eq!(map["b.node"].len(), 40 * MIB);
        assert_eq!(map["filler.bin"], filler);
        assert_eq!(read_archive_bytes_to_map_strict(&tgz).unwrap().len(), 4);
        assert_eq!(
            non_canonical(&tgz, &["package/index.js".to_string()]).unwrap(),
            None
        );

        // 31,858 files in `@mui/icons-material`; the limit was 10,000.
        let names: Vec<String> = (0..12_000).map(|i| format!("package/f{i}.js")).collect();
        let entries: Vec<(&str, u8, &[u8])> = names
            .iter()
            .map(|name| (name.as_str(), FILE, &b"x"[..]))
            .collect();
        assert_eq!(
            read_archive_bytes_to_map(&raw_tar_gz(&entries))
                .unwrap()
                .len(),
            12_000
        );
    }

    /// An entry an installer extracts over a patched file is found where
    /// the old limit fell. The second `package/index.js` starts exactly
    /// 64 MiB into the tar stream: the reader used to stop there, take the
    /// end of its input for the end of the archive, and report no second
    /// entry and the first one's bytes.
    #[test]
    fn a_second_entry_past_the_old_64_mib_mark_is_seen() {
        let files = vec!["package/index.js".to_string()];
        let filler = noise(MIB);
        let pad = vec![0u8; 16 * MIB - 512];
        // 8 blocks of package files, the filler's 2049, three pads of
        // 16 MiB each with their headers, and a last pad up to the mark.
        let last = vec![0u8; 64 * MIB - 8 * 512 - (MIB + 512) - 3 * 16 * MIB - 512];
        let entries: Vec<(&str, u8, &[u8])> = vec![
            ("package/", DIR, b""),
            ("package/index.js", FILE, b"patched"),
            ("package/lib/", DIR, b""),
            ("package/lib/util.js", FILE, b"patched"),
            ("package/README.md", FILE, b"docs"),
            ("package/filler.bin", FILE, &filler),
            ("package/pad1.bin", FILE, &pad),
            ("package/pad2.bin", FILE, &pad),
            ("package/pad3.bin", FILE, &pad),
            ("package/pad4.bin", FILE, &last),
        ];
        assert_eq!(raw_tar(&entries).len(), 64 * MIB, "the old limit");
        let mut shadowing = entries.clone();
        shadowing.push(("package/index.js", FILE, b"original"));
        let tgz = raw_tar_gz(&shadowing);

        assert_eq!(
            non_canonical(&tgz, &files).unwrap().as_deref(),
            Some("more than one entry is written to `index.js`")
        );
        // The map holds what the installers extract: the later entry.
        assert_eq!(
            read_archive_bytes_to_map(&tgz).unwrap()["index.js"],
            b"original"
        );
        // A second entry is refused outright where the tarball is to be
        // reused as it is.
        assert!(matches!(
            read_archive_bytes_to_map_strict(&tgz),
            Err(ArchiveError::NonCanonical(_))
        ));
        // Without the second entry the same tarball is clean.
        let clean = raw_tar_gz(&entries);
        assert_eq!(non_canonical(&clean, &files).unwrap(), None);
        assert_eq!(
            read_archive_bytes_to_map(&clean).unwrap()["index.js"],
            b"patched"
        );
    }

    /// Wherever the limit falls in a tarball, the walk either reaches the
    /// second entry or fails with the limit's error. It never ends early
    /// without one: a limit between two entries used to read as the end of
    /// the archive, so raising the limit alone would only have moved the
    /// place a second entry hides.
    #[test]
    fn a_limit_is_an_error_wherever_it_falls() {
        let files = vec!["package/index.js".to_string()];
        let pad = vec![7u8; 3 * 512];
        let entries: Vec<(&str, u8, &[u8])> = vec![
            ("package/index.js", FILE, b"patched"),
            ("package/pad.bin", FILE, &pad),
            ("package/index.js", FILE, b"original"),
        ];
        let second_entry = raw_tar(&entries[..2]).len() as u64;
        let mut tar_bytes = raw_tar(&entries);
        // What the decoder takes: every entry and one block of the
        // end-of-archive marker. The check has its answer once it has read
        // the second entry's header.
        let decoded = tar_bytes.len() as u64 + 512;
        tar_bytes.extend([0u8; 1024]);
        let stream = tar_bytes.len() as u64;
        let tgz = gzip(&tar_bytes);
        let twice = "more than one entry is written to `index.js`";
        // The same tarball without the second entry: the check reads it
        // to its end, zeros and all, or fails.
        let clean = gzip(&[&raw_tar(&entries[..2])[..], &[0u8; 1024]].concat());

        for limit in 0..=stream + 600 {
            let budget = budget(limit);
            let why = budget.exceeded(Unpacked::Unknown);
            let verdict = non_canonical_within(&tgz, &files, &budget);
            if limit >= second_entry + 512 {
                assert_eq!(verdict.unwrap().as_deref(), Some(twice), "{limit}");
            } else {
                assert_eq!(too_large(verdict), why, "limit {limit}");
            }
            let verdict = non_canonical_within(&clean, &files, &budget);
            if limit >= second_entry + 1024 {
                assert_eq!(verdict.unwrap(), None, "{limit}");
            } else {
                assert_eq!(too_large(verdict), why, "limit {limit}");
            }
            let map = read_archive_from_reader(&tgz[..], &budget, false, true);
            if limit >= decoded {
                assert_eq!(map.unwrap()["index.js"], b"original", "{limit}");
                continue;
            }
            // A member whose header says it does not fit is refused by
            // that header, before it is read.
            let why_map = too_large(map);
            assert!(
                why_map == why || why_map.starts_with("it unpacks to at least "),
                "limit {limit}: {why_map}"
            );
        }
        // The case that was silent: the limit exactly where the second
        // entry's header starts.
        let at_entry = budget(second_entry);
        assert_eq!(
            too_large(non_canonical_within(&tgz, &files, &at_entry)),
            "it unpacks to more than 3 KiB, the limit for one archive"
        );
        assert_eq!(
            too_large(read_archive_from_reader(&tgz[..], &at_entry, false, true)),
            "it unpacks to more than 3 KiB, the limit for one archive"
        );
    }

    /// A header of type `flag` for the link `name`, which points at
    /// `target`: no content follows it.
    fn link(name: &str, flag: u8, target: &str) -> Vec<u8> {
        let mut block = ustar_block(name.as_bytes(), flag, 0);
        block[157..157 + target.len()].copy_from_slice(target.as_bytes());
        block[148..156].fill(b' ');
        let sum: u32 = block.iter().map(|&b| b as u32).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        block.to_vec()
    }

    const SYMLINK: u8 = b'2';
    const HARD_LINK: u8 = b'1';

    /// npm-family installers strip the first path segment whatever it is,
    /// extract links as well as files, and let a later entry win. Each
    /// patched file is one entry, a file under `package/`, with nothing
    /// else at its path, nothing but directories above it and nothing
    /// beneath it. Elsewhere in the archive a link, a name that is not
    /// ASCII or a case twin, which upstream tarballs do contain, fails
    /// nothing.
    #[test]
    fn each_patched_file_is_one_file_entry() {
        let files = vec!["package/index.js".to_string(), "lib/util.js".to_string()];
        let base = raw_tar(&[
            ("package/", DIR, b""),
            ("package/index.js", FILE, b"patched"),
            ("package/lib/", DIR, b""),
            ("package/lib/util.js", FILE, b"patched"),
            ("package/README.md", FILE, b"docs"),
        ]);
        let with = |extra: Vec<u8>| {
            let tgz = gzip(&[&base[..], &extra, &[0u8; 1024]].concat());
            non_canonical(&tgz, &files).unwrap()
        };
        let file = |name: &str| raw_tar(&[(name, FILE, b"original")]);
        assert_eq!(with(vec![]), None, "the canonical shape");
        // Oddities that touch no patched file.
        assert_eq!(with(link("package/docs", SYMLINK, "README.md")), None);
        assert_eq!(
            with(link("package/copy.md", HARD_LINK, "package/README.md")),
            None
        );
        assert_eq!(with(file("package/caf\u{e9}.txt")), None);
        assert_eq!(with(file("package/readme.md")), None, "a case twin");
        assert_eq!(with(raw_tar(&[("package/docs/", DIR, b"")])), None);

        let twice = |file: &str| Some(format!("more than one entry is written to `{file}`"));
        for (extra, why) in [
            // A second entry an installer writes over a patched file.
            (file("package/index.js"), twice("index.js")),
            (file("package/./index.js"), twice("index.js")),
            (file("package//index.js"), twice("index.js")),
            (file("package/INDEX.JS"), twice("index.js")),
            (file("package/x/../index.js"), twice("index.js")),
            (file("package/lib/../lib/util.js"), twice("lib/util.js")),
            (file("package/lib\\util.js"), twice("lib/util.js")),
            (
                link("package/index.js", SYMLINK, "README.md"),
                twice("index.js"),
            ),
            (
                raw_tar(&[("package/index.js/", DIR, b"")]),
                twice("index.js"),
            ),
            // Something that is no directory where `lib/` must be.
            (
                file("package/LIB"),
                Some("`lib` is no directory, where a directory of `lib/util.js` must be".into()),
            ),
            (
                link("package/lib", SYMLINK, "docs"),
                Some("a link is not the only entry at `lib`, or has entries beneath it".into()),
            ),
            // Something beneath a patched file, which then is a directory.
            (
                file("package/index.js/index.js"),
                Some("`index.js/index.js` is beneath the file `index.js`".into()),
            ),
            // An entry under another top-level directory, or under none:
            // the installers drop the first segment whatever it is, and
            // the decoder reads what is under `package/`.
            (
                file("other/index.js"),
                Some("`other/index.js` is not under `package/`".into()),
            ),
            (
                file("other/unrelated.js"),
                Some("`other/unrelated.js` is not under `package/`".into()),
            ),
            (
                file("PACKAGE/index.js"),
                Some("`PACKAGE/index.js` is not under `package/`".into()),
            ),
            (
                file("packages/index.js"),
                Some("`packages/index.js` is not under `package/`".into()),
            ),
            (
                file("index.js"),
                Some("`index.js` is not under `package/`".into()),
            ),
            (
                file("./package/index.js"),
                Some("`./package/index.js` is not under `package/`".into()),
            ),
            (
                file("package"),
                Some("`package` is no directory, where `package/` must be".into()),
            ),
        ] {
            assert_eq!(with(extra), why);
        }

        // A patched file that is no file entry, alone at its path.
        let tgz = gzip(
            &[
                raw_tar(&[("package/lib/util.js", FILE, b"patched")]),
                link("package/index.js", SYMLINK, "lib/util.js"),
                vec![0u8; 1024],
            ]
            .concat(),
        );
        assert_eq!(
            non_canonical(&tgz, &files).unwrap(),
            Some("`index.js` is no file".to_string())
        );
    }

    /// The four ways a tarball got the patched bytes past the decoder and
    /// the original bytes installed that the second review of the check
    /// found, and three more of the same kind. In each the decoder read
    /// the patched bytes for the patched file, and npm 11.19.1 or Yarn
    /// 1.22.19 (the one named) installs the original.
    #[test]
    fn what_the_decoder_and_the_installers_read_differently_is_not_canonical() {
        let package_json = raw_tar(&[("package/package.json", FILE, b"{}")]);
        let file = |name: &str, bytes: &[u8]| raw_tar(&[(name, FILE, bytes)]);
        let naming = |flag: u8, body: &[u8]| raw_tar(&[("././@LongLink", flag, body)]);
        let comment = naming(b'g', &pax(&[("comment", "abc")]));
        let (zero, marker) = ([0u8; 512], [0u8; 1024]);
        // A header whose checksum field `parseInt` reads and a strict
        // octal parse does not: the digits, a space, a `7`.
        let lenient = {
            let mut entry = file("package/index.js", b"original");
            entry[148..156].fill(b' ');
            let sum: u32 = entry[..512].iter().map(|&b| b as u32).sum();
            let text = format!("{sum:o} 7");
            entry[148..156].fill(0);
            entry[148..148 + text.len()].copy_from_slice(text.as_bytes());
            entry
        };
        // An entry for `index.js` where a header declares its content.
        let hidden = file("package/index.js", b"original");
        let behind = |flag: u8| {
            [
                ustar_block(b"package/x/", flag, hidden.len() as u64).to_vec(),
                hidden.clone(),
            ]
            .concat()
        };
        let original = file("package/index.js", b"original");
        let patched = file("package/index.js", b"patched");

        // (who installs the original, the patched file, the entries, why)
        let shapes: Vec<(&str, &str, Vec<Vec<u8>>, &str)> = vec![
            (
                "npm, Yarn 1: a long name, a global PAX comment, then the patched entry, which \
                 the installers write to `zzz.js`",
                "index.js",
                vec![
                    original.clone(),
                    naming(b'L', b"package/zzz.js\0"),
                    comment.clone(),
                    patched.clone(),
                ],
                "a global PAX header follows a header that names an entry, where that entry \
                 must be",
            ),
            (
                "npm, Yarn 1: the same with a PAX path",
                "index.js",
                vec![
                    original.clone(),
                    naming(b'x', &pax(&[("path", "package/zzz.js")])),
                    comment.clone(),
                    patched.clone(),
                ],
                "a global PAX header follows a header that names an entry, where that entry \
                 must be",
            ),
            (
                "npm, Yarn 1: after one zero block, a header with a checksum that is no plain \
                 octal number",
                "index.js",
                vec![patched.clone(), zero.to_vec(), lenient],
                "something other than zeros follows the end of the archive",
            ),
            (
                "npm: the patched bytes in an entry with no top-level directory",
                "index.js",
                vec![original.clone(), file("index.js", b"patched")],
                "`index.js` is not under `package/`",
            ),
            (
                "the patched bytes under another top-level directory, by the decoder's key",
                "lib/util.js",
                vec![
                    file("package/lib/util.js", b"original"),
                    file("lib/util.js", b"patched"),
                ],
                "`lib/util.js` is not under `package/`",
            ),
            (
                "Yarn 1: a symlink to the patched file, then a file by the link's name",
                "index.js",
                vec![
                    patched.clone(),
                    link("package/evil.js", SYMLINK, "index.js"),
                    file("package/evil.js", b"original"),
                ],
                "a link is not the only entry at `evil.js`, or has entries beneath it",
            ),
            (
                "Yarn 1: a hard link to the patched file, then a file by the link's name",
                "index.js",
                vec![
                    patched.clone(),
                    link("package/evil.js", HARD_LINK, "package/index.js"),
                    file("package/evil.js", b"original"),
                ],
                "a link is not the only entry at `evil.js`, or has entries beneath it",
            ),
            (
                "the same, the file first",
                "index.js",
                vec![
                    patched.clone(),
                    file("package/evil.js", b"original"),
                    link("package/evil.js", SYMLINK, "index.js"),
                ],
                "a link is not the only entry at `evil.js`, or has entries beneath it",
            ),
            (
                "a symlink to the package directory, then a file through it",
                "index.js",
                vec![
                    patched.clone(),
                    link("package/alias", SYMLINK, "."),
                    file("package/alias/index.js", b"original"),
                ],
                "`alias/index.js` is beneath the link `alias`",
            ),
            (
                "the same, the file first",
                "index.js",
                vec![
                    patched.clone(),
                    file("package/alias/index.js", b"original"),
                    link("package/alias", SYMLINK, "."),
                ],
                "a link is not the only entry at `alias`, or has entries beneath it",
            ),
            (
                "two links by one name",
                "index.js",
                vec![
                    patched.clone(),
                    link("package/evil.js", SYMLINK, "README.md"),
                    link("package/EVIL.js", SYMLINK, "index.js"),
                ],
                "a link is not the only entry at `evil.js`, or has entries beneath it",
            ),
            (
                "npm, Yarn 1: an entry in what a directory's header declares as its content",
                "index.js",
                vec![patched.clone(), behind(DIR)],
                "`package/x/` is a directory or link with content",
            ),
            (
                "npm: the same behind a file named as a directory",
                "index.js",
                vec![patched.clone(), behind(FILE)],
                "the file `package/x/` is named as a directory",
            ),
            (
                "the same behind a link",
                "index.js",
                vec![patched.clone(), behind(SYMLINK)],
                "`package/x/` is a directory or link with content",
            ),
            (
                "npm: the same behind a file that a PAX path names as a directory",
                "index.js",
                vec![
                    patched.clone(),
                    naming(b'x', &pax(&[("path", "package/x/")])),
                    ustar_block(b"package/fine.js", FILE, hidden.len() as u64).to_vec(),
                    hidden.clone(),
                ],
                "the file `package/x/` is named as a directory",
            ),
            (
                "npm: the same behind a file that a long name names as a directory",
                "index.js",
                vec![
                    patched.clone(),
                    naming(b'L', b"package/x/\0"),
                    ustar_block(b"package/fine.js", FILE, hidden.len() as u64).to_vec(),
                    hidden.clone(),
                ],
                "the file `package/x/` is named as a directory",
            ),
        ];
        let mut wrong = Vec::new();
        for (label, patched_file, entries, why) in shapes {
            let tgz = gzip(&[&package_json[..], &entries.concat(), &marker].concat());
            // What the hash check is given for the patched file: the
            // patched bytes, but for an entry outside `package/`, which
            // the decoder no longer reads.
            let decoded = read_archive_bytes_to_map(&tgz).unwrap();
            let read = match why.ends_with("is not under `package/`") {
                true => &b"original"[..],
                false => b"patched",
            };
            assert_eq!(decoded[patched_file], read, "{label}");
            let verdict = non_canonical(&tgz, &[format!("package/{patched_file}")]);
            if !matches!(&verdict, Ok(Some(said)) if said == why) {
                wrong.push(format!("{label}: {verdict:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));

        // A file is a directory to the installers by the name it is given,
        // not by its own header's: one whose own name ends in a slash,
        // behind a header that names it as a file, is a file to npm and to
        // Yarn 1 as it is to the decoder, content and all.
        for named in [
            naming(b'x', &pax(&[("path", "package/fine.js")])),
            naming(b'L', b"package/fine.js\0"),
        ] {
            let tgz = gzip(
                &[
                    &package_json[..],
                    &patched,
                    &named,
                    &ustar_block(b"package/x/", FILE, hidden.len() as u64),
                    &hidden,
                    &marker,
                ]
                .concat(),
            );
            assert_eq!(
                non_canonical(&tgz, &["package/index.js".to_string()]).unwrap(),
                None
            );
            let decoded = read_archive_bytes_to_map(&tgz).unwrap();
            assert_eq!(decoded["index.js"], b"patched");
            assert_eq!(decoded["fine.js"], hidden);
        }
    }

    /// What a tarball calls an entry is shown escaped and cut short: a
    /// name can be 64 KiB of anything.
    #[test]
    fn a_reason_shows_a_name_escaped_and_cut_short() {
        let files = vec!["package/index.js".to_string()];
        let name = format!("evil\n\u{1b}[31m`{}", "x".repeat(300));
        let tgz = gzip(
            &[
                raw_tar(&[("package/index.js", FILE, b"patched")]),
                raw_tar(&[("././@LongLink", b'L', name.as_bytes())]),
                raw_tar(&[("package/cut.js", FILE, b"x")]),
                vec![0u8; 1024],
            ]
            .concat(),
        );
        let why = non_canonical(&tgz, &files).unwrap().unwrap();
        assert_eq!(
            why,
            format!(
                "`evil\\n\\u{{1b}}[31m`{}...` is not under `package/`",
                "x".repeat(120 - 11)
            )
        );
        assert_eq!(shown(b"package/index.js"), "`package/index.js`");
        assert_eq!(shown(&[b'a'; 120]), format!("`{}`", "a".repeat(120)));
        assert_eq!(shown(&[b'a'; 121]), format!("`{}...`", "a".repeat(120)));
        assert_eq!(shown(b"caf\xc3\xa9 \xff"), "`caf\u{e9} \u{fffd}`");
    }

    /// The tarballs releases before 5.0 packed on the user's machine and
    /// committed: regular files under `package/`, each behind a GNU header
    /// that the tar crate writes, with a GNU long name where a path is
    /// longer than 100 bytes, and the two zero blocks at the end.
    #[test]
    fn a_tarball_as_an_earlier_release_packed_it_is_canonical() {
        let deep = format!("package/{}/deep.js", vec!["d".repeat(30); 5].join("/"));
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::new(6)));
        for (name, data, mode) in [
            ("package/bin/cli.js", &b"#!/usr/bin/env node\n"[..], 0o755),
            (deep.as_str(), b"deep", 0o644),
            ("package/index.js", b"patched", 0o644),
            ("package/package.json", b"{}", 0o644),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(mode);
            header.set_mtime(499_162_500);
            header.set_uid(0);
            header.set_gid(0);
            builder.append_data(&mut header, name, data).unwrap();
        }
        let tgz = builder.into_inner().unwrap().finish().unwrap();
        // The long path is behind a long name.
        let mut raw = Vec::new();
        GzDecoder::new(&tgz[..]).read_to_end(&mut raw).unwrap();
        assert!(raw.chunks(512).any(|block| block[156] == b'L'));

        let files = vec!["package/index.js".to_string(), deep.clone()];
        assert_eq!(non_canonical(&tgz, &files).unwrap(), None);
        let decoded = read_archive_bytes_to_map(&tgz).unwrap();
        assert_eq!(decoded[deep.strip_prefix("package/").unwrap()], b"deep");
        assert_eq!(decoded.len(), 4);
    }

    /// An entry is a file, a directory or a link, and its size is written
    /// in octal. No tarball of the patch service, of the registry or of a
    /// tar writer that was looked at holds anything else.
    #[test]
    fn an_entry_of_another_type_is_not_canonical() {
        let files = vec!["package/index.js".to_string()];
        let package = raw_tar(&[("package/index.js", FILE, b"patched")]);
        let check = |extra: Vec<u8>| {
            non_canonical(
                &gzip(&[&package[..], &extra, &[0u8; 1024]].concat()),
                &files,
            )
            .unwrap()
        };
        for (flag, called) in [
            (b'3', "3"),
            (b'4', "4"),
            (b'6', "6"),
            (b'7', "7"),
            (b'K', "K"),
            (b'M', "M"),
            (b'V', "V"),
            (b'D', "D"),
            (0xff, "\\xff"),
        ] {
            assert_eq!(
                check(raw_tar(&[("package/odd", flag, b"")])),
                Some(format!(
                    "`package/odd` is an entry of type `{called}`, which is no file, directory \
                     or link"
                ))
            );
        }
        // A file of the oldest kind, whose type is a NUL, is a file.
        assert_eq!(check(raw_tar(&[("package/old.js", 0, b"x")])), None);

        // A size in the base-256 form: the first byte has its high bit set.
        let mut big = raw_tar(&[("package/big.bin", FILE, b"")]);
        big[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        big[148..156].fill(b' ');
        let sum: u32 = big[..512].iter().map(|&b| b as u32).sum();
        big[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        assert_eq!(
            check(big),
            Some("the size of `package/big.bin` is not written in octal".to_string())
        );
        // The same on a header that names an entry.
        let mut long = raw_tar(&[("././@LongLink", b'L', b"")]);
        long[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        long[148..156].fill(b' ');
        let sum: u32 = long[..512].iter().map(|&b| b as u32).sum();
        long[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        assert_eq!(
            check(long),
            Some("the size of `././@LongLink` is not written in octal".to_string())
        );
    }

    /// The fields of a header that tell a reader where the next header is
    /// and what the entry is called are read alike only as writers write
    /// them. In each tarball here the decoder reads the patched `index.js`,
    /// and npm 11.19.1, Yarn 1.22.19 or pnpm 11.27.0 (the ones named)
    /// installs another file or none.
    #[test]
    fn a_header_in_a_form_no_writer_writes_is_not_canonical() {
        let files = vec!["package/index.js".to_string()];
        let patched = raw_tar(&[("package/index.js", FILE, b"patched")]);
        let hidden = raw_tar(&[("package/index.js", FILE, b"original")]);
        let marker = [0u8; 1024];
        // A header for `name` with `size` and the checksum `sum` writes.
        let header = |name: &[u8], size: &str, sum: &dyn Fn(u32) -> String| -> Vec<u8> {
            let mut block = ustar_block(name, FILE, 0);
            block[124..136].fill(0);
            block[124..124 + size.len()].copy_from_slice(size.as_bytes());
            block[148..156].fill(b' ');
            let total: u32 = block.iter().map(|&b| b as u32).sum();
            let text = sum(total);
            block[148..156].fill(0);
            block[148..148 + text.len()].copy_from_slice(text.as_bytes());
            block.to_vec()
        };
        let usual = |sum: u32| format!("{sum:06o}\0 ");

        // The forms the tarballs of the registry and of the tar writers
        // hold: octal digits, then spaces or NULs.
        let sums: [&dyn Fn(u32) -> String; 3] = [&usual, &|sum| format!("{sum:06o} \0"), &|sum| {
            format!("{sum:07o}\0")
        }];
        for (size, sum) in ["00000000007\0", "0000000007 \0", "00000000007 "]
            .into_iter()
            .zip(sums)
        {
            let tgz = gzip(
                &[
                    &header(b"package/index.js", size, sum)[..],
                    b"patched",
                    &[0u8; 505],
                    &marker,
                ]
                .concat(),
            );
            assert_eq!(non_canonical(&tgz, &files).unwrap(), None, "{size:?}");
            assert_eq!(
                read_archive_bytes_to_map(&tgz).unwrap()["index.js"],
                b"patched"
            );
        }

        // U+0085 before the digits. This crate's tar reader trims white
        // space off a number as Unicode defines it, which takes U+0085 in;
        // the installers parse the field with `parseInt`, to which U+0085
        // is no white space and the field no number. A size they cannot
        // read is none to npm, Yarn 1 and pnpm, which read the content as
        // headers; a header whose checksum it cannot read npm passes over,
        // and reads on. Either way the original `index.js` installs, from
        // what the decoder reads as the content of `harmless.js`. (The
        // size starts with a space: a first byte with its high bit set
        // makes the field a base-256 number.)
        let nel = '\u{85}';
        let behind_a_size = header(b"package/harmless.js", &format!(" {nel}00002000"), &usual);
        let behind_a_checksum = header(b"package/harmless.js", "00000002000", &|sum| {
            format!("{nel}{sum:05o}")
        });
        assert_eq!(hidden.len(), 0o2000);
        for (header, why) in [
            (
                behind_a_size,
                "the size of `package/harmless.js` is not written in octal",
            ),
            (
                behind_a_checksum,
                "the checksum of `package/harmless.js` is not written in octal",
            ),
        ] {
            let tgz = gzip(&[&patched[..], &header, &hidden, &marker].concat());
            let decoded = read_archive_bytes_to_map(&tgz).unwrap();
            assert_eq!(decoded["index.js"], b"patched");
            assert_eq!(decoded["harmless.js"], hidden);
            assert_eq!(non_canonical(&tgz, &files).unwrap(), Some(why.to_string()));
        }
        // Digits, a space and more: `parseInt` stops at the space. The tar
        // reader takes no such number, so the tarball cannot be read.
        let tgz = gzip(
            &[
                &patched[..],
                &header(b"package/harmless.js", "0002000 777", &usual),
                &hidden,
                &marker,
            ]
            .concat(),
        );
        assert!(non_canonical(&tgz, &files).is_err());

        // A header with no name of its own, behind a PAX header that names
        // it. pnpm ends its read at a block that starts with a NUL, and
        // installs no `index.js`.
        let unnamed = [
            raw_tar(&[(
                "PaxHeader/x",
                b'x',
                &pax(&[("path", "package/index.js")])[..],
            )]),
            header(b"", "00000000007\0", &usual),
            b"patched".to_vec(),
            vec![0u8; 505],
        ]
        .concat();
        let tgz = gzip(&[&unnamed[..], &marker].concat());
        assert_eq!(
            read_archive_bytes_to_map(&tgz).unwrap()["index.js"],
            b"patched"
        );
        assert_eq!(
            non_canonical(&tgz, &files).unwrap(),
            Some("a header has no name of its own".to_string())
        );

        // A byte where ustar keeps the first part of a long name, under
        // the GNU magic or none. npm and this crate's reader take that
        // part under the ustar magic alone; Yarn 1 and pnpm take it under
        // any, and install `package/index.js` in place of `index.js`.
        for magic in [with_gnu_magic, without_magic] {
            let mut entry = patched.clone();
            entry[345] = b'x';
            let tgz = gzip(&[&magic(entry)[..], &marker].concat());
            assert_eq!(
                read_archive_bytes_to_map(&tgz).unwrap()["index.js"],
                b"patched"
            );
            assert_eq!(
                non_canonical(&tgz, &files).unwrap(),
                Some(
                    "`package/index.js` has the first part of a long name and not the ustar \
                     magic"
                        .to_string()
                )
            );
        }
        // A link name on a file. npm takes such a header for no entry and
        // reads the file's content as headers: the original `index.js`
        // installs from it.
        let mut linked = ustar_block(b"package/harmless.js", FILE, hidden.len() as u64);
        linked[157] = b'x';
        linked[148..156].fill(b' ');
        let total: u32 = linked.iter().map(|&b| b as u32).sum();
        linked[148..156].copy_from_slice(usual(total).as_bytes());
        let tgz = gzip(&[&patched[..], &linked, &hidden, &marker].concat());
        let decoded = read_archive_bytes_to_map(&tgz).unwrap();
        assert_eq!(decoded["index.js"], b"patched");
        assert_eq!(decoded["harmless.js"], hidden);
        assert_eq!(
            non_canonical(&tgz, &files).unwrap(),
            Some("`package/harmless.js` has a link name and is no link".to_string())
        );
        // The same with the link name behind a NUL: npm reads a name on
        // after a newline that follows its first NUL.
        let mut behind_a_nul = ustar_block(b"package/harmless.js", FILE, hidden.len() as u64);
        behind_a_nul[157..160].copy_from_slice(b"\0\nx");
        behind_a_nul[148..156].fill(b' ');
        let total: u32 = behind_a_nul.iter().map(|&b| b as u32).sum();
        behind_a_nul[148..156].copy_from_slice(usual(total).as_bytes());
        let tgz = gzip(&[&patched[..], &behind_a_nul, &hidden, &marker].concat());
        let decoded = read_archive_bytes_to_map(&tgz).unwrap();
        assert_eq!(decoded["index.js"], b"patched");
        assert_eq!(decoded["harmless.js"], hidden);
        assert_eq!(
            non_canonical(&tgz, &files).unwrap(),
            Some("`package/harmless.js` has bytes after the end of a name".to_string())
        );
        // Two times after a first part of 130 bytes at most, as node-tar
        // writes them outside `npm pack`, are no part of a name.
        let mut timed = ustar_block(b"package/index.js", FILE, 7);
        timed[476..487].copy_from_slice(b"14712345670");
        timed[488..499].copy_from_slice(b"14712345670");
        timed[148..156].fill(b' ');
        let total: u32 = timed.iter().map(|&b| b as u32).sum();
        timed[148..156].copy_from_slice(usual(total).as_bytes());
        let tgz = gzip(&[&timed[..], b"patched", &[0u8; 505], &marker].concat());
        assert_eq!(non_canonical(&tgz, &files).unwrap(), None);
        // By a PAX header it is no more a file's; a link has one either way.
        let linkpath = raw_tar(&[("PaxHeader/x", b'x', &pax(&[("linkpath", "index.js")])[..])]);
        let tgz = gzip(
            &[
                &patched[..],
                &linkpath,
                &raw_tar(&[("package/fine.js", FILE, b"x")]),
                &marker,
            ]
            .concat(),
        );
        assert_eq!(
            non_canonical(&tgz, &files).unwrap(),
            Some(
                "the PAX header before `package/fine.js` gives it a link name, and it is no \
                 link"
                    .to_string()
            )
        );
        for named in [vec![], linkpath] {
            let tgz = gzip(
                &[
                    &patched[..],
                    &named,
                    &link("package/alias.js", SYMLINK, "index.js"),
                    &marker,
                ]
                .concat(),
            );
            assert_eq!(non_canonical(&tgz, &files).unwrap(), None);
        }

        // A PAX header holds what writers record of a file beside its
        // name and size: its owner, its times, its extended attributes.
        // A record of another kind may be one that a reader unpacks the
        // entry differently for, as libarchive does a sparse file's.
        for (key, kept) in [
            ("mtime", true),
            ("uname", true),
            ("SCHILY.nlink", true),
            ("SCHILY.xattr.com.apple.provenance", true),
            ("LIBARCHIVE.xattr.com.apple.provenance", true),
            ("SUN.holesdata", false),
            ("SCHILY.realsize", false),
            ("hdrcharset", false),
            ("GNU.sparse.major", false),
        ] {
            let tgz = gzip(
                &[
                    &raw_tar(&[("PaxHeader/x", b'x', &pax(&[(key, "1")])[..])]),
                    &patched[..],
                    &marker,
                ]
                .concat(),
            );
            assert_eq!(
                non_canonical(&tgz, &files).unwrap(),
                (!kept).then(|| "a PAX header is not in its usual shape".to_string()),
                "{key}"
            );
        }

        // Under the ustar magic it is how a path of up to 255 bytes is
        // written, which every reader joins alike.
        let mut split = ustar_block(b"index.js", FILE, 7);
        split[345..352].copy_from_slice(b"package");
        split[148..156].fill(b' ');
        let total: u32 = split.iter().map(|&b| b as u32).sum();
        split[148..156].copy_from_slice(usual(total).as_bytes());
        let tgz = gzip(&[&split[..], b"patched", &[0u8; 505], &marker].concat());
        assert_eq!(non_canonical(&tgz, &files).unwrap(), None);
        assert_eq!(
            read_archive_bytes_to_map(&tgz).unwrap()["index.js"],
            b"patched"
        );
    }

    /// A tarball that unpacks to more than the 512 MiB the limit was is
    /// read, and checked as canonical: `mkl` 2025.0.1 unpacks to 521 MiB.
    /// One that declares more than the 1 GiB the limit is fails by that
    /// limit, before its content is read.
    #[test]
    fn a_tarball_past_the_old_512_mib_limit_is_read() {
        let filler = crate::patch::archive_limits::noise(6 * MIB);
        let big = 520 * MIB as u64;
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (name, size) in [
            ("package/noise.bin", filler.len() as u64),
            ("package/big.bin", big),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_path(name).unwrap();
            header.set_size(size);
            header.set_mode(0o644);
            header.set_cksum();
            if name.ends_with("noise.bin") {
                builder.append(&header, &filler[..]).unwrap();
            } else {
                builder
                    .append(&header, std::io::repeat(0x20).take(size))
                    .unwrap();
            }
        }
        let tgz = builder.into_inner().unwrap().finish().unwrap();
        assert_eq!(non_canonical(&tgz, &[]).unwrap(), None);
        let decoded = read_archive_bytes_to_map(&tgz).unwrap();
        assert_eq!(decoded["big.bin"].len() as u64, big);
        drop(decoded);

        // 11 MiB of the tarball's own, so that it may unpack to the limit,
        // and a header that declares one byte more than is left of it.
        let mut over = raw_tar(&[
            ("package/noise.bin", FILE, &filler[..]),
            ("package/more.bin", FILE, &filler[..5 * MIB]),
        ]);
        over.extend_from_slice(&ustar_block(b"package/big.bin", FILE, 1024 * MIB as u64));
        let error = read_archive_bytes_to_map(&gzip(&over)).unwrap_err();
        assert!(error.is_too_large(), "{error}");
        assert!(
            error
                .to_string()
                .contains("over the limit of 1024 MiB for one archive"),
            "{error}"
        );
    }

    /// `entry`, one raw entry, with a header that carries no ustar magic,
    /// as a tar from before ustar wrote it.
    fn without_magic(mut entry: Vec<u8>) -> Vec<u8> {
        entry[257..265].fill(0);
        entry[148..156].fill(b' ');
        let sum: u32 = entry[..512].iter().map(|&b| b as u32).sum();
        entry[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        entry
    }

    /// `entry`, one raw entry, with a header in the GNU format, which
    /// spells the magic `ustar` and two spaces.
    fn with_gnu_magic(mut entry: Vec<u8>) -> Vec<u8> {
        entry[257..265].copy_from_slice(b"ustar  \0");
        entry[148..156].fill(b' ');
        let sum: u32 = entry[..512].iter().map(|&b| b as u32).sum();
        entry[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        entry
    }

    /// PAX records, each `<length> <key>=<value>` and a newline.
    fn pax(records: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in records {
            let rest = format!(" {key}={value}\n");
            let mut len = rest.len() + 1;
            while len.to_string().len() + rest.len() != len {
                len = len.to_string().len() + rest.len();
            }
            out.extend_from_slice(format!("{len}{rest}").as_bytes());
        }
        out
    }

    /// A header that names the entry after it (a GNU long name, a PAX
    /// header) is read differently by this crate's tar reader and by the
    /// installers once it is in any shape but the usual one. Each tarball
    /// here holds the patched `package/index.js` and then an entry whose
    /// own header says `package/harmless.js`, which npm 11.19.1 or Yarn
    /// 1.22.19 (the one named) writes to `index.js`.
    #[test]
    fn a_header_that_names_an_entry_in_another_shape_is_not_canonical() {
        const LONG: u8 = b'L';
        const PAX: u8 = b'x';
        let files = vec!["package/index.js".to_string()];
        let package = raw_tar(&[
            ("package/package.json", FILE, b"{}"),
            ("package/index.js", FILE, b"patched"),
        ]);
        let harmless = raw_tar(&[("package/harmless.js", FILE, b"original")]);
        let naming = |flag: u8, body: &[u8]| raw_tar(&[("././@LongLink", flag, body)]);
        let long = b"package/index.js\0";
        let path = pax(&[("path", "package/index.js")]);
        let (zero, marker, junk) = ([0u8; 512], [0u8; 1024], [0x41u8; 512]);
        let no_magic = |kind: &str| format!("{kind} has neither the ustar nor the GNU magic");
        let unusual = |kind: &str| format!("{kind} is not in its usual shape");
        let misplaced = |kind: &str| {
            format!("{kind} follows a header that names an entry, where that entry must be")
        };
        let odd_type = |flag: char| {
            format!(
                "`././@LongLink` is an entry of type `{flag}`, which is no file, directory or link"
            )
        };
        let after_the_end = "something other than zeros follows the end of the archive";
        let big = [&long[..], &vec![0u8; 64 * 1024]].concat();

        // (what installs the second entry, the headers before it, why)
        let shapes: Vec<(&str, Vec<u8>, String)> = vec![
            (
                "npm, Yarn 1: a long name without the ustar magic",
                without_magic(naming(LONG, long)),
                no_magic("a long name"),
            ),
            (
                "npm, Yarn 1: a PAX header without the ustar magic",
                without_magic(naming(PAX, &path)),
                no_magic("a PAX header"),
            ),
            (
                "npm, Yarn 1: an old GNU long name",
                naming(b'N', long),
                odd_type('N'),
            ),
            ("npm: an old PAX header", naming(b'X', &path), odd_type('X')),
            (
                "npm, Yarn 1: a PAX header with two paths, the last one taken",
                naming(
                    PAX,
                    &pax(&[("path", "package/fine.js"), ("path", "package/index.js")]),
                ),
                unusual("a PAX header"),
            ),
            (
                "npm: a PAX header with an empty line before its path",
                naming(PAX, &[b"\n", &path[..]].concat()),
                unusual("a PAX header"),
            ),
            (
                "Yarn 1: a PAX path and then a long name",
                [naming(PAX, &path), naming(LONG, b"package/fine.js\0")].concat(),
                misplaced("a long name"),
            ),
            (
                "Yarn 1: a global PAX path and then a PAX header",
                [naming(b'g', &path), naming(PAX, &pax(&[("mtime", "1")]))].concat(),
                "a global PAX header holds more than a comment".to_string(),
            ),
            // After the first zero block npm keeps the name it holds
            // across a block that is no header.
            (
                "npm: after a zero block, a long name, then a block that is no header",
                [&zero[..], &naming(LONG, long), &junk].concat(),
                after_the_end.to_string(),
            ),
            (
                "npm, Yarn 1: after a zero block, two long names",
                [
                    &zero[..],
                    &naming(LONG, b"package/other.js\0"),
                    &naming(LONG, long),
                ]
                .concat(),
                after_the_end.to_string(),
            ),
            (
                "npm: after a zero block, a PAX path, then a block that is no header",
                [&zero[..], &naming(PAX, &path), &junk].concat(),
                after_the_end.to_string(),
            ),
            // Shapes no installer was tried on. Each is one the readers
            // have cause to read differently, or that a header-by-header
            // read cannot follow.
            (
                // npm passes over one of more than 1 MiB; Yarn 1 applies it.
                "a long name of more than 64 KiB",
                naming(LONG, &big),
                "a long name is larger than 64 KiB".to_string(),
            ),
            (
                "a long name with bytes after its NUL",
                naming(LONG, b"package/fine.js\0package/index.js\0"),
                unusual("a long name"),
            ),
            (
                "an empty long name",
                naming(LONG, b"\0"),
                unusual("a long name"),
            ),
            (
                "a long link target",
                [naming(b'K', b"index.js\0"), link("package/l.js", b'2', "x")].concat(),
                odd_type('K'),
            ),
            (
                "two PAX headers",
                [naming(PAX, &pax(&[("mtime", "1")])), naming(PAX, &path)].concat(),
                misplaced("a PAX header"),
            ),
            (
                "a long name and then a PAX header without a path",
                [naming(LONG, long), naming(PAX, &pax(&[("mtime", "1")]))].concat(),
                misplaced("a PAX header"),
            ),
            (
                "a PAX record longer than it says",
                naming(PAX, b"20 path=package/index.js\n"),
                unusual("a PAX header"),
            ),
            (
                "a PAX value of two lines",
                naming(PAX, &pax(&[("comment", "x\n25 path=package/index.js")])),
                unusual("a PAX header"),
            ),
            (
                // The entry after it is 8 bytes by its own header.
                "a PAX size that is not the entry's",
                naming(PAX, &pax(&[("size", "1024")])),
                "the PAX header before `package/harmless.js` gives it another size than its \
                 own header"
                    .to_string(),
            ),
            (
                "a PAX header that names a sparse file",
                naming(PAX, &pax(&[("GNU.sparse.name", "package/index.js")])),
                unusual("a PAX header"),
            ),
            (
                "a global PAX header with more than a comment",
                naming(b'g', &pax(&[("size", "1024")])),
                "a global PAX header holds more than a comment".to_string(),
            ),
            (
                "a global PAX header of more than 64 KiB",
                naming(b'g', &pax(&[("comment", &"c".repeat(70_000))])),
                "a global PAX header is larger than 64 KiB".to_string(),
            ),
            (
                "a sparse file",
                raw_tar(&[("package/sparse.bin", b'S', b"")]),
                "`package/sparse.bin` is an entry of type `S`, which is no file, directory or \
                 link"
                    .to_string(),
            ),
        ];
        // Every shape is tried before the test fails, so one run shows
        // each that is missed.
        let mut wrong = Vec::new();
        for (label, named, why) in &shapes {
            let tgz = gzip(&[&package[..], named, &harmless, &marker].concat());
            let verdict = non_canonical(&tgz, &files);
            if !matches!(&verdict, Ok(Some(said)) if said == why) {
                wrong.push(format!("{label}: {verdict:?}"));
            }
        }
        // A name with no entry before the zero block: npm gives it to the
        // entry after the block.
        for tail in [&harmless[..], &[]] {
            let tgz = gzip(&[&package[..], &naming(LONG, long), &zero, tail, &marker].concat());
            let verdict = non_canonical(&tgz, &files);
            let why = "a header that names an entry has no entry after it";
            if !matches!(&verdict, Ok(Some(said)) if said == why) {
                wrong.push(format!("a long name and then a zero block: {verdict:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The headers that name an entry, as tar writers make them, are read:
    /// a tarball with long paths is canonical, a patched file with a long
    /// path is counted once, and the decoder knows it by the same name.
    /// The shapes are those of `npm pack`, bsdtar (`--format pax` and
    /// `gnutar`), Python's `tarfile` and `git archive`.
    #[test]
    fn a_header_that_names_an_entry_in_its_usual_shape_is_read() {
        const LONG: u8 = b'L';
        const PAX: u8 = b'x';
        let deep = format!(
            "package/{}/{}.js",
            vec!["d".repeat(40); 6].join("/"),
            "b".repeat(120)
        );
        let patched = deep.strip_prefix("package/").unwrap().to_string();
        let files = vec!["package/index.js".to_string(), deep.clone()];
        let naming = |flag: u8, body: &[u8]| raw_tar(&[("././@LongLink", flag, body)]);
        let long_name = [deep.as_bytes(), b"\0"].concat();
        // Its own header holds what fits of the name.
        let cut = raw_tar(&[(&deep[..99], FILE, b"deep")]);
        let package = raw_tar(&[
            ("package/", DIR, b""),
            ("package/package.json", FILE, b"{}"),
            ("package/index.js", FILE, b"patched"),
        ]);
        let marker = [0u8; 1024];

        let by_long_name = [naming(LONG, &long_name), cut.clone()].concat();
        let by_pax = [
            naming(
                PAX,
                &pax(&[
                    ("path", &deep),
                    ("mtime", "1796142524.519055416"),
                    ("size", "4"),
                ]),
            ),
            cut.clone(),
        ]
        .concat();
        let usual: Vec<(&str, Vec<u8>)> = vec![
            ("a GNU long name", by_long_name.clone()),
            (
                "a GNU long name in a GNU header, as bsdtar and Python write",
                [
                    with_gnu_magic(naming(LONG, &long_name)),
                    with_gnu_magic(cut.clone()),
                ]
                .concat(),
            ),
            ("a PAX path, with the times and the size", by_pax.clone()),
            (
                "a global PAX comment, as git archive writes",
                [
                    naming(b'g', &pax(&[("comment", &"d5".repeat(20))])),
                    by_pax.clone(),
                ]
                .concat(),
            ),
            (
                "a PAX header on every entry, as bsdtar writes",
                [
                    naming(PAX, &pax(&[("ctime", "1.5"), ("atime", "2.5")])),
                    raw_tar(&[("package/lib/", DIR, b"")]),
                    by_pax.clone(),
                    naming(PAX, &pax(&[("mtime", "3.5")])),
                    raw_tar(&[("package/lib/a.js", FILE, b"a")]),
                ]
                .concat(),
            ),
            (
                "a long name and a PAX header before links",
                [
                    by_long_name.clone(),
                    naming(LONG, b"package/link.js\0"),
                    link("package/link.js", b'2', "index.js"),
                    naming(PAX, &pax(&[("linkpath", "index.js"), ("mtime", "3.5")])),
                    link("package/other.js", b'2', "index.js"),
                ]
                .concat(),
            ),
        ];
        for (label, named) in &usual {
            let tgz = gzip(&[&package[..], named, &marker].concat());
            assert_eq!(non_canonical(&tgz, &files).unwrap(), None, "{label}");
            // The decoder gives the entry the same name.
            assert_eq!(
                read_archive_bytes_to_map(&tgz).unwrap()[&patched],
                b"deep",
                "{label}"
            );
            // And it is that name the entry is counted under: another
            // entry given it is a second one.
            for second in [&by_long_name, &by_pax] {
                let twice = gzip(&[&package[..], named, second, &marker].concat());
                assert_eq!(
                    non_canonical(&twice, &files).unwrap(),
                    // A name this long is cut where it is shown.
                    Some(format!(
                        "more than one entry is written to {}",
                        shown(patched.as_bytes())
                    )),
                    "{label}"
                );
            }
        }
        // A header that names another entry is none itself: 30 files, each
        // behind a PAX header, are 30 entries to the limit, as they are to
        // the decoder.
        let thirty = ArchiveLimits {
            max_entries: 30,
            ..ArchiveLimits::IN_MEMORY
        };
        let many: Vec<u8> = (0..30)
            .flat_map(|i| {
                let name = format!("package/f{i}.js");
                [
                    naming(PAX, &pax(&[("path", &name), ("size", "1")])),
                    raw_tar(&[(&name, FILE, b"x")]),
                ]
                .concat()
            })
            .collect();
        let tgz = gzip(&[&many[..], &marker].concat());
        let budget = thirty.budget(tgz.len() as u64);
        assert_eq!(non_canonical_within(&tgz, &files, &budget).unwrap(), None);
        assert_eq!(
            read_archive_from_reader(&tgz[..], &budget, false, true)
                .unwrap()
                .len(),
            30
        );
    }

    #[test]
    fn pax_records_are_taken_only_in_the_shape_every_reader_reads_alike() {
        let records = |body: &[u8]| {
            pax_records(body).map(|records| {
                records
                    .into_iter()
                    .map(|(key, value)| {
                        (
                            String::from_utf8_lossy(key).into_owned(),
                            String::from_utf8_lossy(value).into_owned(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
        };
        let pair = |key: &str, value: &str| (key.to_string(), value.to_string());
        assert_eq!(records(b""), Some(vec![]));
        // The record is 25 bytes: its length, a space, the pair, a newline.
        assert_eq!(
            pax(&[("path", "package/index.js")]),
            b"25 path=package/index.js\n"
        );
        assert_eq!(
            records(b"25 path=package/index.js\n11 size=27\n"),
            Some(vec![pair("path", "package/index.js"), pair("size", "27")])
        );
        // A value may hold `=` and be empty.
        assert_eq!(
            records(b"11 a=b=c d\n5 k=\n"),
            Some(vec![pair("a", "b=c d"), pair("k", "")])
        );
        for body in [
            // A length that is not the record's.
            &b"24 path=package/index.js\n"[..],
            b"26 path=package/index.js\n",
            b"99 path=package/index.js\n",
            // A length that is no plain number.
            b"025 path=package/index.js\n",
            b"+25 path=package/index.js\n",
            b" 25 path=package/index.js\n",
            b"path=package/index.js\n",
            // No newline at its end, an empty line, a line inside a value.
            b"25 path=package/index.js ",
            b"\n25 path=package/index.js\n",
            b"25 path=package/index.js\n\n",
            b"38 comment=x\n25 path=package/index.js\n",
            // No key.
            b"7 =abc\n",
            b"7 abcd\n",
            // Bytes after the last record.
            b"25 path=package/index.js\n\0",
        ] {
            assert_eq!(records(body), None, "{:?}", String::from_utf8_lossy(body));
        }

        assert_eq!(long_name(b"package/a.js\0"), Some(b"package/a.js".to_vec()));
        assert_eq!(long_name(b"package/a.js"), Some(b"package/a.js".to_vec()));
        assert_eq!(
            long_name(b"package/a.js\0\0\0"),
            Some(b"package/a.js".to_vec())
        );
        assert_eq!(long_name(b"package/a.js\0package/b.js\0"), None);
        assert_eq!(long_name(b"\0"), None);
        assert_eq!(long_name(b""), None);
    }

    /// A tarball ends at its first all-zero block, and the installers read
    /// on past it, each to a different point: npm past one zero block and
    /// into a second gzip stream while it has seen no end-of-archive
    /// marker, Yarn 1 past the marker and into a second gzip stream as
    /// well, each by its own reading of what a header is. So nothing but
    /// zeros follows that block, and the file is one gzip stream.
    #[test]
    fn only_zeros_follow_the_end_and_the_file_is_one_gzip_stream() {
        let files = vec!["package/index.js".to_string()];
        let package = raw_tar(&[
            ("package/package.json", FILE, b"{}"),
            ("package/index.js", FILE, b"patched"),
        ]);
        let second = raw_tar(&[("package/index.js", FILE, b"original")]);
        let other = raw_tar(&[("package/other.js", FILE, b"x")]);
        let (zero, marker, junk) = ([0u8; 512], [0u8; 1024], [0x41u8; 512]);
        let whole = [&package[..], &marker].concat();
        let late = [&second[..], &marker].concat();
        let after_the_end = "something other than zeros follows the end of the archive";
        let after_the_stream = "bytes follow the gzip stream";

        let refused: Vec<(&str, Vec<u8>, &str)> = vec![
            // A second entry for the patched file, where an installer
            // was seen to take it from.
            (
                "after one zero block",
                gzip(&[&package[..], &zero, &late].concat()),
                after_the_end,
            ),
            (
                "after one zero block and a block that is no header",
                gzip(&[&package[..], &zero, &junk, &late].concat()),
                after_the_end,
            ),
            (
                "after the marker",
                gzip(&[&whole[..], &late].concat()),
                after_the_end,
            ),
            (
                "after the marker and one more zero block",
                gzip(&[&whole[..], &zero, &late].concat()),
                after_the_end,
            ),
            (
                "in a second gzip stream, the first without a marker",
                [gzip(&package), gzip(&late)].concat(),
                after_the_stream,
            ),
            (
                "in a second gzip stream, after the marker",
                [gzip(&whole), gzip(&late)].concat(),
                after_the_stream,
            ),
            // And what is no entry at all: nothing follows but zeros.
            (
                "another file after the marker",
                gzip(&[&whole[..], &other, &marker].concat()),
                after_the_end,
            ),
            (
                "blocks that are no header after the marker",
                gzip(&[&whole[..], &junk, &junk].concat()),
                after_the_end,
            ),
            (
                "one byte that is not zero after the marker",
                gzip(&[&whole[..], &[0u8; 700], &[1u8]].concat()),
                after_the_end,
            ),
            (
                "a second gzip stream of zeros",
                [gzip(&whole), gzip(&marker)].concat(),
                after_the_stream,
            ),
            (
                "a second gzip stream that holds no tar",
                [gzip(&whole), gzip(b"not a tar stream")].concat(),
                after_the_stream,
            ),
            (
                "bytes after the gzip stream that start no other",
                [gzip(&whole), b"GARBAGE".repeat(16)].concat(),
                after_the_stream,
            ),
            (
                "zeros after the gzip stream",
                [gzip(&whole), vec![0u8; 512]].concat(),
                after_the_stream,
            ),
            (
                "one byte after the gzip stream",
                [gzip(&whole), vec![0u8]].concat(),
                after_the_stream,
            ),
        ];
        for (label, tgz, why) in &refused {
            assert_eq!(
                non_canonical(tgz, &files).unwrap().as_deref(),
                Some(*why),
                "{label}"
            );
        }
        // What the decoder hashes of a second entry there is the first,
        // which is why the check has to answer for the rest.
        for (_, tgz, _) in &refused[..6] {
            assert_eq!(
                read_archive_bytes_to_map(tgz).unwrap()["index.js"],
                b"patched"
            );
        }

        let canonical: Vec<(&str, Vec<u8>)> = vec![
            ("two zero blocks, as npm pack writes", gzip(&whole)),
            ("no marker", gzip(&package)),
            ("one zero block", gzip(&[&package[..], &zero].concat())),
            (
                "zero padding to a 10 KiB record, as GNU tar writes",
                gzip(&[&package[..], &vec![0u8; 10240 - package.len()]].concat()),
            ),
            (
                "zeros that end in the middle of a block",
                gzip(&[&whole[..], &[0u8; 100]].concat()),
            ),
        ];
        for (label, tgz) in &canonical {
            assert_eq!(non_canonical(tgz, &files).unwrap(), None, "{label}");
        }

        // The limits count the zeros after the end: they are inflated to
        // be looked at.
        let padded = gzip(&[&whole[..], &vec![0u8; 8192]].concat());
        assert_eq!(
            non_canonical_within(&padded, &files, &budget(whole.len() as u64 + 8192)).unwrap(),
            None
        );
        assert_eq!(
            too_large(non_canonical_within(
                &padded,
                &files,
                &budget(whole.len() as u64 + 8191)
            )),
            "it unpacks to more than 11 KiB, the limit for one archive"
        );
    }

    #[test]
    fn test_read_archive_rejects_oversize_entry_header() {
        // Forge a header that claims a 1 GiB entry backed by tiny actual
        // data. Without the size check, `Vec::with_capacity` would attempt
        // the 1 GiB allocation. The claim is held to what an archive of
        // these few hundred bytes may unpack to, and refused unread.
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("oversize.tar.gz");
        let entry = raw_entry(b"big.bin", 1024 * 1024 * 1024, b"tiny");
        write_raw_tar_gz(&archive, &[entry]);

        assert_eq!(
            too_large(read_archive_to_map(&archive)),
            "it unpacks to at least 1025 MiB, over 100 times its own size (1 KiB) and the \
             64 MiB every archive may use"
        );
        // A claim past what is left of the budget is refused the same way
        // further into an archive.
        let padding = vec![0u8; 512];
        let tgz = raw_tar_gz(&[("package/a.bin", FILE, &padding)]);
        let mut tar_bytes = raw_tar(&[("package/a.bin", FILE, &padding)]);
        tar_bytes.extend(raw_entry(b"package/b.bin", 4096, b"tiny"));
        tar_bytes.extend([0u8; 1024]);
        let claim = gzip(&tar_bytes);
        assert_eq!(
            read_archive_from_reader(&tgz[..], &budget(4096), false, true)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            too_large(read_archive_from_reader(
                &claim[..],
                &budget(4096),
                false,
                true
            )),
            "it unpacks to at least 6 KiB, over the limit of 4 KiB for one archive"
        );
    }

    /// A limit that only the canonical check meets, in the part of a
    /// tarball the decoder does not read, is named like any other: here
    /// 80 MiB of zeros after the end of a whole package.
    #[test]
    fn a_limit_met_after_the_end_of_the_archive_is_named() {
        let files = vec!["package/index.js".to_string()];
        let package = raw_tar(&[
            ("package/package.json", FILE, b"{}"),
            ("package/index.js", FILE, b"patched"),
        ]);
        let tgz = gzip(&[&package[..], &vec![0u8; 80 * MIB]].concat());
        assert!(tgz.len() < 128 * 1024, "{}", tgz.len());

        // The decoder ends at the first zero block, within every limit.
        assert_eq!(read_archive_bytes_to_map(&tgz).unwrap().len(), 2);
        let why = too_large(non_canonical(&tgz, &files));
        assert!(
            why.starts_with("it unpacks to more than 64 MiB, over 100 times its own size (")
                && why.ends_with(" KiB) and the 64 MiB every archive may use"),
            "{why}"
        );
        assert_eq!(limit_exceeded(&tgz), Some(why));
    }

    /// The size in a member's header is its author's claim. Before any of
    /// the content is read it reserves 128 KiB at most, however much the
    /// archive's budget would allow it, and the buffer then grows with what
    /// arrives, up to the declared size and never past it.
    #[test]
    fn a_members_declared_size_alone_reserves_little() {
        // 400 MiB claimed, ten bytes there.
        let bytes = read_member(&mut &b"ten bytes!"[..], 400 * MIB as u64).unwrap();
        assert_eq!(bytes, b"ten bytes!");
        assert!(
            bytes.capacity() <= 128 * 1024,
            "{} bytes reserved for ten",
            bytes.capacity()
        );

        let content = noise(3 * MIB + 17);
        let bytes = read_member(&mut &content[..], content.len() as u64).unwrap();
        assert_eq!(bytes, content);
        assert_eq!(bytes.capacity(), content.len());
        // No more than the declared size is taken from a longer input.
        let bytes = read_member(&mut &content[..], 1000).unwrap();
        assert_eq!(bytes, content[..1000]);
    }

    #[test]
    fn test_read_archive_rejects_too_many_entries() {
        // One more entry than the limit. Each entry is empty so the
        // archive itself is small.
        let limits = ArchiveLimits {
            max_entries: 50,
            ..ArchiveLimits::IN_MEMORY
        };
        let tgz_of = |count: usize| {
            let names: Vec<String> = (0..count).map(|i| format!("package/f{i}")).collect();
            let entries: Vec<(&str, u8, &[u8])> = names
                .iter()
                .map(|name| (name.as_str(), FILE, &b""[..]))
                .collect();
            raw_tar_gz(&entries)
        };
        let files = vec!["package/f0".to_string()];

        let at_limit = tgz_of(50);
        let budget = limits.budget(at_limit.len() as u64);
        assert_eq!(
            read_archive_from_reader(&at_limit[..], &budget, false, true)
                .unwrap()
                .len(),
            50
        );
        assert_eq!(
            non_canonical_within(&at_limit, &files, &budget).unwrap(),
            None
        );

        let over = tgz_of(51);
        let budget = limits.budget(over.len() as u64);
        let why = "it holds more than 50 entries, the limit for one archive";
        assert_eq!(
            too_large(read_archive_from_reader(&over[..], &budget, false, true)),
            why
        );
        assert_eq!(too_large(non_canonical_within(&over, &files, &budget)), why);
    }

    #[test]
    fn test_read_archive_decompression_bomb_is_refused() {
        // Five members of 16 MiB of zeros: 80 MiB of tar stream in an
        // archive of some 80 KiB, which gzip shrinks a thousandfold. An
        // archive that small may unpack to 64 MiB and no more, however
        // high the limit for a large one is.
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("bomb.tar.gz");
        let chunk = vec![0u8; 16 * MIB - 1];
        let entries: Vec<Vec<u8>> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|name| {
                let name = format!("package/{name}.bin");
                raw_entry(name.as_bytes(), chunk.len() as u64, &chunk)
            })
            .collect();
        write_raw_tar_gz(&archive, &entries);
        let on_disk = std::fs::metadata(&archive).unwrap().len();
        assert!(on_disk < 128 * 1024, "{on_disk}");

        // The fourth member, with the headers before it, does not fit in
        // what is left of the 64 MiB: its header says so, and it is
        // refused before it is read.
        let why = too_large(read_archive_to_map(&archive));
        assert!(
            why.starts_with("it unpacks to at least 65 MiB, over 100 times its own size (")
                && why.ends_with(" KiB) and the 64 MiB every archive may use"),
            "{why}"
        );
        // A reader that holds no member meets the limit while inflating.
        let bytes = std::fs::read(&archive).unwrap();
        let why = too_large(non_canonical(&bytes, &["package/a.bin".to_string()]));
        assert!(
            why.starts_with("it unpacks to more than 64 MiB, over 100 times its own size ("),
            "{why}"
        );
    }
}
