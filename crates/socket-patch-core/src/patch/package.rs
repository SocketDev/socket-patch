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

/// Read a `.tar.gz` archive into a map of `normalized_path -> bytes`.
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
        .or_else(|| limit(shadowed_member(bytes, &[]).err()))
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

/// The first of `files` (package-relative paths, as a patch record keys
/// them) that an npm-family installer could write from an archive entry
/// other than the one the lenient decoder read, or `None` when each is
/// written exactly once.
///
/// The installers (npm, pnpm, yarn, bun) strip the FIRST path segment of
/// every entry whatever it is, extract links and other entry types as
/// well as regular files, and let a later entry overwrite an earlier one;
/// on a case-insensitive filesystem names differing only in case collide
/// too. The decoder strips only a literal `package/` and keeps regular
/// files. So an archive can hold the patched `package/index.js`, which is
/// what gets hashed, and a second `other/index.js`, `package/./index.js`,
/// `package/INDEX.JS` or a link named `package/index.js`, which is what
/// gets installed. A file counts as shadowed when more than one entry
/// lands on its path (ASCII case folded), or when an entry that is not a
/// directory sits where one of its parent directories must be.
///
/// Unlike [`read_archive_bytes_to_map_strict`] this judges only the listed
/// files: an upstream tarball with a link, a non-ASCII name or a case twin
/// somewhere else still passes.
///
/// # How far it reads
///
/// The decoder ends a tarball at the first all-zero block of its first gzip
/// member. The installers read further, each to a different point (npm
/// 11.19.1 and Yarn 1.22.19, each given a tarball as a `file:` dependency):
///
/// | A second entry for a patched file | npm installs | Yarn 1 installs |
/// |---|---|---|
/// | after one zero block | the second | the second |
/// | after one zero block and a block that is no header | the second | nothing (it fails) |
/// | in a second gzip member, the first without a marker | the second | the second |
/// | after the marker (two zero blocks) | the first | the second |
/// | in a second gzip member, after the marker | the first | the second |
///
/// So every entry up to that first zero block is judged or the call fails,
/// as the decoder would, and then every entry after it is judged too: past
/// zero blocks and past blocks that are no tar header (npm passes over one
/// with a warning), to the end of the gzip member, and through each gzip
/// member that follows. Nothing in that part fails the check for being
/// unreadable, since padding and trailing bytes are no entries: only an
/// entry there that lands on a patched file does, or a limit. A tarball
/// past a limit is [`ArchiveError::TooLarge`] wherever the limit is met,
/// never one whose entries beyond the limit went unseen.
///
/// # What an entry is called
///
/// An entry's name can come from a header before it: a GNU long name (type
/// `L`) or a PAX header (`x`). The readers agree on that name only while
/// the header is in its usual shape. Away from it each goes its own way
/// (installed as above; "the second" is an entry whose own header names
/// another file):
///
/// | The header before the second entry | npm installs | Yarn 1 installs |
/// |---|---|---|
/// | `L` or `x` without the ustar or GNU magic (this crate's reader applies neither) | the second | the second |
/// | an old GNU long name (`N`) | the second | the second |
/// | an old PAX header (`X`) | the second | nothing (it fails) |
/// | `x` with two `path` records (this crate's reader takes the first) | the second | the second |
/// | `x` with an empty line before its `path` (this crate's reader stops there) | the second | the first |
/// | `x` with a `path`, then `L` with another name | the first | the second |
/// | a global PAX header (`g`) with a `path`, then any `x` | the first | the second |
/// | `L` of more than 1 MiB | the first | the second |
/// | after a zero block: `L` or `x`, then a block that is no header | the second | nothing (it fails) |
///
/// So the stream is walked header by header, and a header that names
/// another entry is taken only in the one shape every reader reads alike
/// ([`Writers::header`]). Any other shape counts as a second entry for a
/// patched file, whichever file the entry after it would have been: which
/// one it is depends on the installer.
pub(crate) fn shadowed_member(
    bytes: &[u8],
    files: &[String],
) -> Result<Option<String>, ArchiveError> {
    shadowed_member_within(bytes, files, &budget_of(bytes))
}

/// [`shadowed_member`] within `budget`.
fn shadowed_member_within(
    bytes: &[u8],
    files: &[String],
    budget: &Budget,
) -> Result<Option<String>, ArchiveError> {
    let mut inflated = Bounded::new(GzMembers::first_of(bytes), budget);
    let shadowed = shadowed_in_tar(&mut inflated, files, budget);
    within_budget(shadowed, &inflated, budget)
}

/// The gzip members of a tarball as one stream: the first alone, as the
/// decoder reads a tarball, until [`Self::follow_the_rest`], then each
/// member that follows it. Bytes after a member that do not start another
/// one end the stream, as they do for a gunzip.
struct GzMembers<'a> {
    member: flate2::bufread::GzDecoder<&'a [u8]>,
    follow: bool,
}

impl<'a> GzMembers<'a> {
    fn first_of(bytes: &'a [u8]) -> Self {
        GzMembers {
            member: flate2::bufread::GzDecoder::new(bytes),
            follow: false,
        }
    }

    fn follow_the_rest(&mut self) {
        self.follow = true;
    }
}

impl Read for GzMembers<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.member.read(buf)?;
            if n > 0 || buf.is_empty() || !self.follow {
                return Ok(n);
            }
            // The member has ended: the decoder took its input up to the
            // end of the member's trailer and no further.
            let rest: &[u8] = self.member.get_ref();
            if !rest.starts_with(&[0x1f, 0x8b]) {
                return Ok(0);
            }
            self.member = flate2::bufread::GzDecoder::new(rest);
        }
    }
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

/// Whether a header of type `flag` names another entry instead of being
/// one: a GNU long name or long link (`L`, `K`; `N`, the old long name), a
/// PAX header (`x`; `X`, the old one), a global PAX header (`g`).
fn names_another(flag: u8) -> bool {
    matches!(flag, b'L' | b'N' | b'K' | b'x' | b'X' | b'g')
}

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

/// What the headers since the last entry say of the next one.
#[derive(Default)]
struct Named {
    /// The name a GNU long name gives it.
    long_name: Option<Vec<u8>>,
    /// The `path` and the `size` a PAX header gives it.
    pax: Option<(Option<Vec<u8>>, Option<u64>)>,
}

/// Count the header `entry` of a raw read against the entry limit, as the
/// decoder counts: a header that names another entry is none to it.
fn count_header<R: Read>(
    entry: &tar::Entry<'_, R>,
    entry_count: &mut usize,
    budget: &Budget,
) -> Result<(), ArchiveError> {
    if names_another(entry.header().entry_type().as_byte()) {
        return Ok(());
    }
    count_entry(entry_count, budget)
}

/// How many entries an installer writes onto each patched file.
struct Writers {
    counts: HashMap<String, usize>,
    named: Named,
}

impl Writers {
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
        Writers {
            counts: files
                .iter()
                .map(|file| (Self::fold(normalize_file_path(file)), 0))
                .collect(),
            named: Named::default(),
        }
    }

    /// The patched file to answer with when an entry's name cannot be told
    /// for every installer: the entry may be written onto any of them.
    fn any(&self) -> Option<String> {
        self.counts.keys().min().cloned()
    }

    /// Whether a header named an entry and none has followed it.
    fn names_no_entry(&self) -> bool {
        self.named.long_name.is_some() || self.named.pax.is_some()
    }

    /// Take the next header of the tar stream, read raw: the headers that
    /// name another entry come as they are written, and are held here to
    /// the one shape every reader reads alike (the table on
    /// [`shadowed_member`]). `tail` is the part past the first zero block,
    /// where a block that is no header is passed over and a reader may
    /// carry a name across it: no such header is taken there. `Some` is a
    /// patched file an installer may write from another entry.
    fn header<R: Read>(
        &mut self,
        entry: &mut tar::Entry<'_, R>,
        tail: bool,
    ) -> std::io::Result<Option<String>> {
        let header = entry.header();
        let flag = header.entry_type().as_byte();
        // What this crate's reader asks of a header before it applies it
        // as a long name or a PAX header. The installers ask for less.
        let magic = header.as_ustar().is_some() || header.as_gnu().is_some();
        match flag {
            flag if tail && names_another(flag) => Ok(self.any()),
            // The old long name and the old PAX header, which this crate's
            // reader never applies, and a sparse file, whose map a raw read
            // does not follow.
            b'N' | b'X' | b'S' => Ok(self.any()),
            b'L' | b'K' | b'x' if !magic => Ok(self.any()),
            // A long link target: the entry after it is a link, counted
            // under its own name.
            b'K' => Ok(None),
            b'L' => {
                let name = naming_body(entry)?.as_deref().and_then(long_name);
                match name {
                    Some(name) if self.named.long_name.is_none() => {
                        self.named.long_name = Some(name);
                        Ok(None)
                    }
                    _ => Ok(self.any()),
                }
            }
            b'x' => {
                let body = naming_body(entry)?;
                let records = body.as_deref().and_then(pax_records);
                let (Some(records), None) = (records, &self.named.pax) else {
                    return Ok(self.any());
                };
                let (mut path, mut size) = (None, None);
                for (key, value) in records {
                    let usual = match key {
                        b"path" => !value.is_empty() && path.replace(value.to_vec()).is_none(),
                        b"size" => {
                            let digits = value.iter().all(u8::is_ascii_digit);
                            let bytes =
                                std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                            digits && bytes.is_some() && size.replace(bytes).is_none()
                        }
                        // The name of a sparse file, for a reader that
                        // unpacks one.
                        key => !key.starts_with(b"GNU.sparse."),
                    };
                    if !usual {
                        return Ok(self.any());
                    }
                }
                self.named.pax = Some((path, size.flatten()));
                Ok(None)
            }
            // A global PAX header: what `git archive` writes, a comment.
            // Yarn 1 gives a `path` in one to an entry that has a PAX
            // header of its own, and npm gives every entry its `size`.
            b'g' => {
                let body = naming_body(entry)?;
                let comment_only = body
                    .as_deref()
                    .and_then(pax_records)
                    .is_some_and(|records| records.iter().all(|(key, _)| *key == b"comment"));
                Ok(if comment_only { None } else { self.any() })
            }
            flag => self.entry(entry, flag),
        }
    }

    /// Count the entry `entry` under the name the headers before it give
    /// it, or its own. `Some` is a patched file it makes unwritable (an
    /// entry that is not a directory where one of the file's parent
    /// directories must be), or one it may be written onto when its name
    /// cannot be told for every installer.
    fn entry<R: Read>(
        &mut self,
        entry: &tar::Entry<'_, R>,
        flag: u8,
    ) -> std::io::Result<Option<String>> {
        let named = std::mem::take(&mut self.named);
        let (pax_path, pax_size) = named.pax.unwrap_or_default();
        // Read raw, the entry is as long as its own header says. A PAX
        // size that says otherwise moves where a reader that applies it
        // looks for the next header.
        if pax_size.is_some_and(|size| entry.header().entry_size().ok() != Some(size)) {
            return Ok(self.any());
        }
        let name = match (named.long_name, pax_path) {
            // npm takes the later of the two, Yarn 1 the PAX path.
            (Some(_), Some(_)) => return Ok(self.any()),
            (Some(name), None) | (None, Some(name)) => name,
            (None, None) => entry.path_bytes().into_owned(),
        };
        if flag == tar::EntryType::Directory.as_byte() {
            return Ok(None);
        }
        let raw = String::from_utf8_lossy(&name).replace('\\', "/");
        let folded = Self::fold(&raw);
        // What is left after the installer drops the first segment.
        let Some((_, installed)) = folded.split_once('/') else {
            return Ok(None);
        };
        if let Some(count) = self.counts.get_mut(installed) {
            *count += 1;
            return Ok(None);
        }
        Ok(self
            .counts
            .keys()
            .find(|file| {
                file.strip_prefix(installed)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
            .cloned())
    }

    /// The first patched file more than one entry is written onto.
    fn shadowed(self) -> Option<String> {
        self.counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(file, _)| file)
            .min()
    }
}

/// [`shadowed_member`] over the tar stream `inflated` (see there for how
/// far it reads).
fn shadowed_in_tar(
    inflated: &mut Bounded<GzMembers<'_>>,
    files: &[String],
    budget: &Budget,
) -> Result<Option<String>, ArchiveError> {
    let mut writers = Writers::of(files);
    let mut entry_count: usize = 0;
    {
        // To the first zero block of the first gzip member: what the
        // decoder reads, so an entry that cannot be read fails the check.
        let mut tar = Archive::new(&mut *inflated);
        for entry in tar.entries()?.raw(true) {
            let mut entry = entry?;
            count_header(&entry, &mut entry_count, budget)?;
            if let Some(file) = writers.header(&mut entry, false)? {
                return Ok(Some(file));
            }
        }
    }
    // A name with no entry before the zero block: npm gives it to the
    // entry after the block.
    if writers.names_no_entry() {
        return Ok(writers.any());
    }
    // Then what follows it, to the end of every gzip member. The tar reader
    // took the stream up to the end of that zero block, so the next reader
    // starts on a block boundary.
    inflated.inner_mut().follow_the_rest();
    loop {
        let before = inflated.taken();
        let mut rest = Archive::new(&mut *inflated);
        rest.set_ignore_zeros(true);
        let mut ended = true;
        for entry in rest.entries()?.raw(true) {
            // A block that is no header: the reader took that block and
            // stops for good, so another one goes on from the next block.
            let Ok(mut entry) = entry else {
                ended = false;
                break;
            };
            count_header(&entry, &mut entry_count, budget)?;
            if let Some(file) = writers.header(&mut entry, true)? {
                return Ok(Some(file));
            }
        }
        // A limit that was met is the caller's to report. A reader that
        // failed without taking a byte would fail the same way again.
        if ended || inflated.over() || inflated.taken() == before {
            break;
        }
    }
    Ok(writers.shadowed())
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
                ("lib/util.js", b"patched util"),
            ],
        );

        let map = read_archive_to_map(&archive).unwrap();
        assert_eq!(map.len(), 2);
        // The "package/" prefix is stripped.
        assert_eq!(map.get("index.js").unwrap(), b"patched index");
        assert_eq!(map.get("lib/util.js").unwrap(), b"patched util");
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
        write_raw_archive(&archive, b"./lib/util.js", b"ok");

        let map = read_archive_to_map(&archive).unwrap();
        // The entry survives validation (the `./` segment is preserved in the
        // key, matching the existing non-canonicalizing behavior).
        assert_eq!(map.len(), 1, "curdir-prefixed real path must be accepted");
        assert_eq!(map.values().next().map(|v| v.as_slice()), Some(&b"ok"[..]));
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
        write_archive(&archive, &[("only.txt", original)]);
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
            shadowed_member(&tgz, &["package/index.js".to_string()]).unwrap(),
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
            shadowed_member(&tgz, &files).unwrap(),
            Some("index.js".to_string())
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
        assert_eq!(shadowed_member(&clean, &files).unwrap(), None);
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
        // end-of-archive marker. The check for a second entry reads on to
        // the end of the stream.
        let decoded = tar_bytes.len() as u64 + 512;
        tar_bytes.extend([0u8; 1024]);
        let stream = tar_bytes.len() as u64;
        let tgz = gzip(&tar_bytes);

        for limit in 0..=stream + 600 {
            let budget = budget(limit);
            let why = budget.exceeded(Unpacked::Unknown);
            let shadowed = shadowed_member_within(&tgz, &files, &budget);
            if limit >= stream {
                assert_eq!(shadowed.unwrap(), Some("index.js".to_string()), "{limit}");
            } else {
                assert_eq!(too_large(shadowed), why, "limit {limit}");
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
            too_large(shadowed_member_within(&tgz, &files, &at_entry)),
            "it unpacks to more than 3 KiB, the limit for one archive"
        );
        assert_eq!(
            too_large(read_archive_from_reader(&tgz[..], &at_entry, false, true)),
            "it unpacks to more than 3 KiB, the limit for one archive"
        );
    }

    /// npm-family installers strip the first path segment whatever it is,
    /// extract links as well as files, and let a later entry win. A patched
    /// file is shadowed when another entry lands on its path or where one
    /// of its directories must be; anything odd elsewhere in the archive
    /// (which upstream tarballs do contain, and vendoring accepts) is not
    /// this check's business.
    #[test]
    fn shadowed_member_judges_only_the_listed_files() {
        const SYMLINK: u8 = b'2';
        let files = vec!["package/index.js".to_string(), "lib/util.js".to_string()];
        let base: &[(&str, u8, &[u8])] = &[
            ("package/", DIR, b""),
            ("package/index.js", FILE, b"patched"),
            ("package/lib/", DIR, b""),
            ("package/lib/util.js", FILE, b"patched"),
            ("package/README.md", FILE, b"docs"),
        ];
        let with = |extra: &[(&'static str, u8, &'static [u8])]| {
            let mut entries = base.to_vec();
            entries.extend_from_slice(extra);
            shadowed_member(&raw_tar_gz(&entries), &files).unwrap()
        };
        assert_eq!(with(&[]), None, "the canonical shape");
        // Oddities that touch no patched file.
        assert_eq!(with(&[("package/docs", SYMLINK, b"")]), None);
        assert_eq!(with(&[("package/caf\u{e9}.txt", FILE, b"x")]), None);
        assert_eq!(with(&[("package/readme.md", FILE, b"case twin")]), None);
        assert_eq!(with(&[("other/unrelated.js", FILE, b"x")]), None);
        // A second entry the installer writes over a patched file.
        for (extra, shadowed) in [
            (("other/index.js", FILE), "index.js"),
            (("package/./index.js", FILE), "index.js"),
            (("package//index.js", FILE), "index.js"),
            (("package/INDEX.JS", FILE), "index.js"),
            (("package/x/../index.js", FILE), "index.js"),
            (("package/lib/../lib/util.js", FILE), "lib/util.js"),
            (("package/index.js", SYMLINK), "index.js"),
            (("package/index.js", FILE), "index.js"),
            (("x/lib/util.js", FILE), "lib/util.js"),
            // Not a directory where `lib/` must be.
            (("other/lib", SYMLINK), "lib/util.js"),
            (("package/LIB", FILE), "lib/util.js"),
        ] {
            assert_eq!(
                with(&[(extra.0, extra.1, b"original")]),
                Some(shadowed.to_string()),
                "{extra:?}"
            );
        }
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
    fn a_second_entry_named_by_a_header_before_it_is_seen() {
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

        let before_the_end: Vec<(&str, Vec<u8>)> = vec![
            (
                "npm, Yarn 1: a long name without the ustar magic",
                without_magic(naming(LONG, long)),
            ),
            (
                "npm, Yarn 1: a PAX header without the ustar magic",
                without_magic(naming(PAX, &path)),
            ),
            ("npm, Yarn 1: an old GNU long name", naming(b'N', long)),
            ("npm: an old PAX header", naming(b'X', &path)),
            (
                "npm, Yarn 1: a PAX header with two paths, the last one taken",
                naming(
                    PAX,
                    &pax(&[("path", "package/fine.js"), ("path", "package/index.js")]),
                ),
            ),
            (
                "npm: a PAX header with an empty line before its path",
                naming(PAX, &[b"\n", &path[..]].concat()),
            ),
            (
                "Yarn 1: a PAX path and then a long name",
                [naming(PAX, &path), naming(LONG, b"package/fine.js\0")].concat(),
            ),
            (
                "Yarn 1: a global PAX path and then a PAX header",
                [naming(b'g', &path), naming(PAX, &pax(&[("mtime", "1")]))].concat(),
            ),
        ];
        // Every shape is tried before the test fails, so one run shows
        // each that is missed.
        let mut missed = Vec::new();
        for (label, named) in &before_the_end {
            let tgz = gzip(&[&package[..], named, &harmless, &marker].concat());
            let shadowed = shadowed_member(&tgz, &files);
            if !matches!(&shadowed, Ok(Some(file)) if file == "index.js") {
                missed.push(format!("before the end: {label}: {shadowed:?}"));
            }
        }

        // After the first zero block, where a block that is no header is
        // passed over: npm keeps the name it holds across such a block.
        let after_a_zero_block: Vec<(&str, Vec<u8>)> = vec![
            (
                "npm: a long name, then a block that is no header",
                [&naming(LONG, long)[..], &junk].concat(),
            ),
            (
                "npm, Yarn 1: two long names",
                [naming(LONG, b"package/other.js\0"), naming(LONG, long)].concat(),
            ),
            (
                "npm: a PAX path, then a block that is no header",
                [&naming(PAX, &path)[..], &junk].concat(),
            ),
        ];
        for (label, named) in &after_a_zero_block {
            let tgz = gzip(&[&package[..], &zero, named, &harmless, &marker].concat());
            let shadowed = shadowed_member(&tgz, &files);
            if !matches!(&shadowed, Ok(Some(file)) if file == "index.js") {
                missed.push(format!("after a zero block: {label}: {shadowed:?}"));
            }
        }

        // Shapes no installer was tried on. Each is one the readers have
        // cause to read differently, or that a header-by-header read
        // cannot follow, so each is refused as well.
        let big = [&long[..], &vec![0u8; 64 * 1024]].concat();
        let unusual: Vec<(&str, Vec<u8>)> = vec![
            // npm passes over one of more than 1 MiB; Yarn 1 applies it.
            ("a long name of more than 64 KiB", naming(LONG, &big)),
            (
                "a long name with bytes after its NUL",
                naming(LONG, b"package/fine.js\0package/index.js\0"),
            ),
            ("an empty long name", naming(LONG, b"\0")),
            (
                "a long link target without the ustar magic",
                without_magic(naming(b'K', long)),
            ),
            (
                "two PAX headers",
                [naming(PAX, &pax(&[("mtime", "1")])), naming(PAX, &path)].concat(),
            ),
            (
                "a PAX record longer than it says",
                naming(PAX, b"20 path=package/index.js\n"),
            ),
            (
                "a PAX value of two lines",
                naming(PAX, &pax(&[("comment", "x\n25 path=package/index.js")])),
            ),
            (
                // The entry after it is 8 bytes by its own header.
                "a PAX size that is not the entry's",
                naming(PAX, &pax(&[("size", "1024")])),
            ),
            (
                "a PAX header that names a sparse file",
                naming(PAX, &pax(&[("GNU.sparse.name", "package/index.js")])),
            ),
            (
                "a global PAX header with more than a comment",
                naming(b'g', &pax(&[("size", "1024")])),
            ),
            (
                "a sparse file",
                raw_tar(&[("package/sparse.bin", b'S', b"")]),
            ),
        ];
        for (label, named) in &unusual {
            let tgz = gzip(&[&package[..], named, &harmless, &marker].concat());
            let shadowed = shadowed_member(&tgz, &files);
            if !matches!(&shadowed, Ok(Some(file)) if file == "index.js") {
                missed.push(format!("unusual: {label}: {shadowed:?}"));
            }
        }
        // A name with no entry before the zero block: npm gives it to the
        // entry after the block.
        let tgz = gzip(&[&package[..], &naming(LONG, long), &zero, &harmless, &marker].concat());
        let shadowed = shadowed_member(&tgz, &files);
        if !matches!(&shadowed, Ok(Some(file)) if file == "index.js") {
            missed.push(format!("a long name and then a zero block: {shadowed:?}"));
        }
        assert!(missed.is_empty(), "{}", missed.join("\n"));
    }

    /// The headers that name an entry, as tar writers make them, are read:
    /// a tarball with long paths verifies, a patched file with a long path
    /// is counted once, and the decoder knows it by the same name. The
    /// shapes are those of `npm pack`, bsdtar (`--format pax` and
    /// `gnutar`), Python's `tarfile` and `git archive`.
    #[test]
    fn a_header_that_names_an_entry_in_its_usual_shape_is_read() {
        const LONG: u8 = b'L';
        const PAX: u8 = b'x';
        const SYMLINK: u8 = b'2';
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
                "a long link target and a long name before a link",
                [
                    by_long_name.clone(),
                    naming(b'K', b"index.js\0"),
                    naming(LONG, b"package/link.js\0"),
                    raw_tar(&[("package/link.js", SYMLINK, b"")]),
                ]
                .concat(),
            ),
        ];
        for (label, named) in &usual {
            let tgz = gzip(&[&package[..], named, &marker].concat());
            assert_eq!(shadowed_member(&tgz, &files).unwrap(), None, "{label}");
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
                    shadowed_member(&twice, &files).unwrap(),
                    Some(patched.clone()),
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
        assert_eq!(shadowed_member_within(&tgz, &files, &budget).unwrap(), None);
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

    /// The installers read a tarball further than the decoder, which ends
    /// at the first zero block of the first gzip member (the table on
    /// [`shadowed_member`]). A second entry for a patched file anywhere in
    /// what they read is found; what is no entry there fails nothing.
    #[test]
    fn a_second_entry_past_the_first_zero_block_or_gzip_member_is_seen() {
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

        let shadowing: Vec<(&str, Vec<u8>)> = vec![
            (
                "after one zero block",
                gzip(&[&package[..], &zero, &late].concat()),
            ),
            (
                "after one zero block and a block that is no header",
                gzip(&[&package[..], &zero, &junk, &late].concat()),
            ),
            (
                "after a zero block, a block that is no header and a zero block",
                gzip(&[&package[..], &zero, &junk, &zero, &late].concat()),
            ),
            ("after the marker", gzip(&[&whole[..], &late].concat())),
            (
                "after the marker and one more zero block",
                gzip(&[&whole[..], &zero, &late].concat()),
            ),
            (
                "in a second gzip member, the first without a marker",
                [gzip(&package), gzip(&late)].concat(),
            ),
            (
                "in a second gzip member, after the marker",
                [gzip(&whole), gzip(&late)].concat(),
            ),
            (
                "in a third gzip member",
                [gzip(&whole), gzip(&marker), gzip(&late)].concat(),
            ),
            (
                // The header is read before the member breaks off.
                "in a second gzip member that is cut short",
                [gzip(&whole), {
                    let member = gzip(&[&second[..], &noise(4096)].concat());
                    member[..member.len() - 512].to_vec()
                }]
                .concat(),
            ),
        ];
        for (label, tgz) in &shadowing {
            assert_eq!(
                shadowed_member(tgz, &files).unwrap(),
                Some("index.js".to_string()),
                "{label}"
            );
            // What the decoder hashes is the first entry, which is why the
            // check has to read on.
            assert_eq!(
                read_archive_bytes_to_map(tgz).unwrap()["index.js"],
                b"patched",
                "{label}"
            );
        }

        let clean: Vec<(&str, Vec<u8>)> = vec![
            ("two zero blocks, as npm pack writes", gzip(&whole)),
            ("no marker", gzip(&package)),
            (
                "zero padding to a 10 KiB record, as GNU tar writes",
                gzip(&[&package[..], &vec![0u8; 10240 - package.len()]].concat()),
            ),
            (
                "blocks that are no header after the marker",
                gzip(&[&whole[..], &junk, &junk].concat()),
            ),
            (
                "less than a block after the marker",
                gzip(&[&whole[..], &[7u8; 100]].concat()),
            ),
            (
                "bytes after the gzip member that start no other",
                [gzip(&whole), b"GARBAGE".repeat(16)].concat(),
            ),
            (
                "the start of a gzip member and nothing else",
                [gzip(&whole), gzip(&late)[..12].to_vec()].concat(),
            ),
            (
                "a second gzip member that holds no tar",
                [gzip(&whole), gzip(b"not a tar stream")].concat(),
            ),
            (
                "another file after the marker",
                gzip(&[&whole[..], &other, &marker].concat()),
            ),
            (
                "another file in a second gzip member",
                [gzip(&whole), gzip(&[&other[..], &marker].concat())].concat(),
            ),
        ];
        for (label, tgz) in &clean {
            assert_eq!(shadowed_member(tgz, &files).unwrap(), None, "{label}");
        }

        // The limits hold past the first zero block too: on what is
        // inflated there, and on the entries counted.
        let padded = gzip(&[&whole[..], &vec![0u8; 8192]].concat());
        assert_eq!(
            shadowed_member_within(&padded, &files, &budget(whole.len() as u64 + 8192)).unwrap(),
            None
        );
        assert_eq!(
            too_large(shadowed_member_within(
                &padded,
                &files,
                &budget(whole.len() as u64 + 8191)
            )),
            "it unpacks to more than 11 KiB, the limit for one archive"
        );
        let two_entries = ArchiveLimits {
            max_entries: 2,
            ..ArchiveLimits::IN_MEMORY
        };
        let tgz = gzip(&[&whole[..], &other, &marker].concat());
        assert_eq!(
            too_large(shadowed_member_within(
                &tgz,
                &files,
                &two_entries.budget(tgz.len() as u64)
            )),
            "it holds more than 2 entries, the limit for one archive"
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

    /// A limit that only the check for a second entry meets, in the part of
    /// a tarball the decoder does not read, is named like any other: here a
    /// second gzip member of 80 MiB of zeros after a whole package.
    #[test]
    fn a_limit_met_past_the_first_gzip_member_is_named() {
        let files = vec!["package/index.js".to_string()];
        let package = raw_tar_gz(&[
            ("package/package.json", FILE, b"{}"),
            ("package/index.js", FILE, b"patched"),
        ]);
        let tgz = [package, gzip(&vec![0u8; 80 * MIB])].concat();
        assert!(tgz.len() < 128 * 1024, "{}", tgz.len());

        // The decoder ends at the first member, within every limit.
        assert_eq!(read_archive_bytes_to_map(&tgz).unwrap().len(), 2);
        let why = too_large(shadowed_member(&tgz, &files));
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
            shadowed_member_within(&at_limit, &files, &budget).unwrap(),
            None
        );

        let over = tgz_of(51);
        let budget = limits.budget(over.len() as u64);
        let why = "it holds more than 50 entries, the limit for one archive";
        assert_eq!(
            too_large(read_archive_from_reader(&over[..], &budget, false, true)),
            why
        );
        assert_eq!(
            too_large(shadowed_member_within(&over, &files, &budget)),
            why
        );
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
        let entries: Vec<Vec<u8>> = [&b"a.bin"[..], b"b.bin", b"c.bin", b"d.bin", b"e.bin"]
            .iter()
            .map(|name| raw_entry(name, chunk.len() as u64, &chunk))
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
        let why = too_large(shadowed_member(&bytes, &["a.bin".to_string()]));
        assert!(
            why.starts_with("it unpacks to more than 64 MiB, over 100 times its own size ("),
            "{why}"
        );
    }
}
