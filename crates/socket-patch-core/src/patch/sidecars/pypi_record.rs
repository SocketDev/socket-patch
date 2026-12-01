//! PyPI `.dist-info/RECORD` rows of the files a patch wrote.
//!
//! An installed distribution's `RECORD` lists every file its installer
//! wrote, one CSV row each: `path,sha256=<urlsafe base64, no padding>,<size>`,
//! paths relative to site-packages. `pip uninstall` and `uv pip uninstall`
//! remove exactly the files it lists, and integrity tools compare its
//! hashes with the files on disk. A patched file under its pre-patch row
//! reads as tampered with, and a file a patch added, with no row, is left
//! behind by an uninstall or an upgrade.
//!
//! So after an apply the rows of the patched files are brought in line with
//! them, and after a rollback they are put back. Only a row that is known
//! to be about the bytes this run replaced is touched:
//!
//! - [`snapshot`] reads each file before the write (apply) or before the
//!   restore (rollback): its sha256 and size, or that it is not there.
//! - Afterwards a row that already describes the file is left alone. A row
//!   that describes the snapshot gets the new hash and size written into
//!   those two fields, in place: the path as written, the quoting, `=`
//!   padding, an empty size, the line terminator and the row's position
//!   are all kept. A file the write created gets a row appended; a row
//!   that describes a file the restore deleted is removed. Append and
//!   remove are inverses, so an apply followed by a rollback leaves
//!   `RECORD` byte for byte what it was.
//! - Every other row is somebody else's state and stays as it is: a hash
//!   that matches neither side, another algorithm, no hash, a size that
//!   disagrees, two rows for one path, no row for a file that was already
//!   there.
//!
//! Nothing here fails a patch. A `RECORD` that is missing, linked, not the
//! CSV an installer writes or not writable is left exactly as it is, and
//! apply reports the `pypi_record_stale` advisory it always did, with the
//! reason. A copy conda built is recorded in the environment's
//! `conda-meta`, which is not rewritten, so its `RECORD` is not either.
//!
//! A run that writes no file (every file already patched, or already
//! restored) rewrites nothing: without the bytes the file held before, a
//! row that disagrees with it cannot be told from one somebody else wrote.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use sha2::{Digest, Sha256};

use super::{
    SidecarAdvisory, SidecarAdvisoryCode, SidecarFile, SidecarFileAction, SidecarPayload,
    SidecarSeverity,
};
use crate::crawlers::Ecosystem;
use crate::hash::git_sha256::compute_git_sha256_from_bytes;
use crate::patch::apply::{
    apply_file_patch_at, is_missing_path, is_safe_relative_subpath, normalize_file_path,
};
use crate::utils::fs::read_regular_to_bytes;
use crate::utils::purl::{parse_pypi_purl, strip_purl_qualifiers};
use crate::utils::record_csv::{parse_row, quote_field, Row};

const RECORD: &str = "RECORD";

/// Largest `RECORD` read. The ones installers write run to a few hundred
/// kilobytes for the largest distributions.
const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;

/// What a file holds, in the terms a `RECORD` row states it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Content {
    /// The urlsafe base64 of the sha256, without padding.
    sha256: String,
    size: u64,
}

impl Content {
    fn of(bytes: &[u8]) -> Self {
        Self {
            sha256: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)),
            size: bytes.len() as u64,
        }
    }
}

/// A patch file as the package holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Absent,
    File(Content),
}

/// The state of the file at `rel` in `site`; `None` when it is there but
/// could not be read.
async fn state_of(site: &Path, rel: &str) -> Option<State> {
    match read_regular_to_bytes(&site.join(rel)).await {
        Ok(bytes) => Some(State::File(Content::of(&bytes))),
        Err(e) if is_missing_path(&e) => Some(State::Absent),
        Err(_) => None,
    }
}

/// What the files of a patch held when [`snapshot`] read them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    files: HashMap<String, State>,
}

/// The state of each of `files` (patch-file keys, `package/` prefix
/// allowed) in the site-packages directory `pkg_path`. Call it before the
/// write (apply) or before the restore (rollback): the rows that describe
/// these bytes are the ones [`fixup`] and [`resync_after_rollback`] bring
/// in line afterwards. `None` for a package that is not a PyPI one.
pub async fn snapshot(package_key: &str, pkg_path: &Path, files: &[String]) -> Option<Snapshot> {
    if Ecosystem::from_purl(package_key) != Some(Ecosystem::Pypi) {
        return None;
    }
    let mut out = Snapshot::default();
    for rel in record_paths(files) {
        if let Some(state) = state_of(pkg_path, &rel).await {
            out.files.insert(rel, state);
        }
    }
    Some(out)
}

/// A path as `RECORD` writes it: `/`-separated on every platform.
fn record_path(path: &str) -> std::borrow::Cow<'_, str> {
    if cfg!(windows) && path.contains('\\') {
        std::borrow::Cow::Owned(path.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(path)
    }
}

/// The patch-file keys `files` as `RECORD` paths, each once, in order.
/// A key that would leave the package directory names no file of it.
fn record_paths(files: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    files
        .iter()
        .map(|key| record_path(normalize_file_path(key)).into_owned())
        .filter(|rel| is_safe_relative_subpath(rel) && seen.insert(rel.clone()))
        .collect()
}

/// Why the rows of some patched file were left as they were.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Left {
    /// conda built the copy: `conda-meta` is its record, and is not
    /// rewritten.
    CondaBuild,
    /// No `.dist-info` of the distribution, or no `RECORD` in it (an
    /// `.egg-info` install, a distro package).
    NoRecord,
    /// `RECORD`, or the `.dist-info` holding it, is a link or not a
    /// regular file.
    NotRegular,
    /// `RECORD` could not be read, or is not the CSV an installer writes.
    Unreadable,
    /// The patch replaces `RECORD` itself.
    PatchedRecord,
    /// Some row was not about the bytes the run replaced.
    Rows,
    /// The new `RECORD` could not be written.
    Unwritable(String),
}

impl Left {
    /// The sentence that ends apply's advisory. A conda build keeps the
    /// advisory as it is: it already says which records are stale there.
    fn why(&self) -> Option<String> {
        Some(match self {
            Left::CondaBuild => return None,
            Left::NoRecord => "RECORD was not rewritten: the distribution has no \
                               .dist-info/RECORD."
                .to_string(),
            Left::NotRegular => "RECORD was not rewritten: .dist-info/RECORD, or its directory, \
                                 is a symbolic link or not a regular file."
                .to_string(),
            Left::Unreadable => "RECORD was not rewritten: .dist-info/RECORD could not be read \
                                 as the CSV file an installer writes."
                .to_string(),
            Left::PatchedRecord => "RECORD was not rewritten: the patch replaces \
                                    .dist-info/RECORD itself."
                .to_string(),
            Left::Rows => "RECORD rows that did not describe a file as it was before the patch \
                           (another hash or size, no sha256 hash, no row, or more than one) \
                           were left as they are."
                .to_string(),
            Left::Unwritable(e) => {
                format!("RECORD was not rewritten: it could not be written ({e}).")
            }
        })
    }
}

/// An installed distribution's `RECORD`.
struct Located {
    dist_info: PathBuf,
    /// `<name>-<version>.dist-info/RECORD`, as its own row names it.
    rel: String,
    text: String,
}

/// The `RECORD` of the distribution `package_key` names in `site`, found
/// through the `METADATA` of its `.dist-info` (the directory's name is not
/// canonical, and the purl may carry qualifiers).
async fn locate(package_key: &str, site: &Path) -> Result<Located, Left> {
    let (name, version) =
        parse_pypi_purl(strip_purl_qualifiers(package_key)).ok_or(Left::NoRecord)?;
    let dist_info = crate::patch::conda_copy::metadata_dir(site, &name, &version)
        .await
        .ok_or(Left::NoRecord)?;
    let dir_name = dist_info
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| name.ends_with(".dist-info"))
        .ok_or(Left::NoRecord)?
        .to_string();
    // Neither the directory nor the file is followed through a link: a
    // linked `RECORD` belongs to whatever it points into (an installer's
    // cache, another environment), not to this copy.
    match tokio::fs::symlink_metadata(&dist_info).await {
        Ok(meta) if meta.is_dir() => {}
        _ => return Err(Left::NotRegular),
    }
    let path = dist_info.join(RECORD);
    match tokio::fs::symlink_metadata(&path).await {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_RECORD_BYTES => {}
        Ok(meta) if meta.is_file() => return Err(Left::Unreadable),
        Ok(_) => return Err(Left::NotRegular),
        Err(e) if is_missing_path(&e) => return Err(Left::NoRecord),
        Err(_) => return Err(Left::Unreadable),
    }
    let bytes = read_regular_to_bytes(&path)
        .await
        .map_err(|_| Left::Unreadable)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(Left::Unreadable);
    }
    let text = String::from_utf8(bytes).map_err(|_| Left::Unreadable)?;
    Ok(Located {
        dist_info,
        rel: format!("{dir_name}/{RECORD}"),
        text,
    })
}

/// One line of a `RECORD`: the row, and the terminator it was written
/// with (`\n`, `\r\n`, or none on a last line that has none).
struct Line<'a> {
    body: &'a str,
    eol: &'a str,
}

fn split_lines(text: &str) -> Vec<Line<'_>> {
    text.split_inclusive('\n')
        .map(|raw| {
            let body = match raw.strip_suffix('\n') {
                Some(body) => body.strip_suffix('\r').unwrap_or(body),
                None => raw,
            };
            Line {
                body,
                eol: &raw[body.len()..],
            }
        })
        .collect()
}

/// What a row says about its file, when it says it with a sha256.
struct Claim<'a> {
    /// The digest as written, without its padding.
    digest: &'a str,
    /// Whether the digest was written with its `=` padding.
    padded: bool,
    /// The size; `None` when the field is empty.
    size: Option<u64>,
    hash_span: std::ops::Range<usize>,
    size_span: std::ops::Range<usize>,
}

impl<'a> Claim<'a> {
    /// The claim of `row`, split from the line `body`. `None` for a row
    /// this module does not rewrite: not exactly three fields, a hash
    /// field that is quoted, empty or another algorithm's, a size that is
    /// not a plain decimal number.
    fn of(body: &'a str, row: &'a Row) -> Option<Self> {
        let [_, hash, size] = row.fields.as_slice() else {
            return None;
        };
        // Written without quotes, so replacing the span replaces the value.
        if body[hash.span.clone()] != hash.value || body[size.span.clone()] != size.value {
            return None;
        }
        let digest = hash.value.strip_prefix("sha256=")?;
        let (digest, padded) = match digest.strip_suffix('=') {
            Some(digest) => (digest, true),
            None => (digest, false),
        };
        if digest.is_empty() {
            return None;
        }
        let size_value = if size.value.is_empty() {
            None
        } else {
            let parsed = size.value.parse::<u64>().ok()?;
            // `007` or `+7` would not come back as written.
            if parsed.to_string() != size.value {
                return None;
            }
            Some(parsed)
        };
        Some(Self {
            digest,
            padded,
            size: size_value,
            hash_span: hash.span.clone(),
            size_span: size.span.clone(),
        })
    }

    fn describes(&self, content: &Content) -> bool {
        self.digest == content.sha256 && self.size.is_none_or(|size| size == content.size)
    }

    /// The line `body` with this claim's hash and size replaced by
    /// `content`'s, every other byte kept.
    fn rewritten(&self, body: &str, content: &Content) -> String {
        let size = match self.size {
            Some(_) => content.size.to_string(),
            None => String::new(),
        };
        format!(
            "{}sha256={}{}{}{}{}",
            &body[..self.hash_span.start],
            content.sha256,
            if self.padded { "=" } else { "" },
            &body[self.hash_span.end..self.size_span.start],
            size,
            &body[self.size_span.end..],
        )
    }
}

/// What becomes of one line.
enum Edit {
    Keep,
    Replace(String),
    Remove,
}

/// The `RECORD` text after `edits` (one per line) and with `appended` rows
/// at the end, terminated with `eol`.
///
/// Appending keeps whether the file ends with a line terminator, and
/// removing the last row puts that back: a row appended behind a last line
/// that had no terminator gave that line one, which goes with the row.
fn render(lines: &[Line<'_>], edits: &[Edit], appended: &[String], eol: &str) -> String {
    let mut out = String::new();
    let mut last_eol = 0;
    let mut removed_open_tail = false;
    for (line, edit) in lines.iter().zip(edits) {
        match edit {
            Edit::Remove => {
                removed_open_tail = line.eol.is_empty();
                continue;
            }
            Edit::Keep => out.push_str(line.body),
            Edit::Replace(body) => out.push_str(body),
        }
        out.push_str(line.eol);
        last_eol = line.eol.len();
        removed_open_tail = false;
    }
    if removed_open_tail {
        out.truncate(out.len() - last_eol);
    }
    for row in appended {
        if out.is_empty() || out.ends_with('\n') {
            out.push_str(row);
            out.push_str(eol);
        } else {
            out.push_str(eol);
            out.push_str(row);
        }
    }
    out
}

/// What [`sync`] did.
#[derive(Debug, Default, PartialEq, Eq)]
struct Synced {
    /// The `RECORD` it rewrote, relative to site-packages.
    rewritten: Option<String>,
    /// Why some row was left as it was.
    left: Option<Left>,
}

impl Synced {
    fn left(left: Left) -> Self {
        Self {
            rewritten: None,
            left: Some(left),
        }
    }
}

/// Bring the rows of `files` in the `RECORD` of `package_key`'s copy in
/// `site` in line with the files as they are now, going by what they held
/// in `pre` (see the module docs for the rule).
async fn sync(package_key: &str, site: &Path, files: &[String], pre: Option<&Snapshot>) -> Synced {
    let paths = record_paths(files);
    if paths.is_empty() {
        return Synced::default();
    }
    if crate::patch::conda_copy::conda_build(package_key, site)
        .await
        .is_some()
    {
        return Synced::left(Left::CondaBuild);
    }
    let record = match locate(package_key, site).await {
        Ok(record) => record,
        Err(left) => return Synced::left(left),
    };
    if paths.contains(&record.rel) {
        return Synced::left(Left::PatchedRecord);
    }

    let lines = split_lines(&record.text);
    let wanted: HashSet<&str> = paths.iter().map(String::as_str).collect();
    let mut rows: Vec<Row> = Vec::with_capacity(lines.len());
    let mut rows_of: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, line) in lines.iter().enumerate() {
        let row = parse_row(line.body);
        // A quoted field left open holds a line break: the rows are not
        // the lines, and a line-wise edit could cut one in two.
        if row.unterminated {
            return Synced::left(Left::Unreadable);
        }
        let path = record_path(&row.fields[0].value);
        if wanted.contains(&*path) {
            rows_of.entry(path.into_owned()).or_default().push(index);
        }
        rows.push(row);
    }

    let mut edits: Vec<Edit> = lines.iter().map(|_| Edit::Keep).collect();
    let mut appended: Vec<String> = Vec::new();
    let mut left_rows = false;
    for path in &paths {
        let Some(now) = state_of(site, path).await else {
            left_rows = true;
            continue;
        };
        let before = pre.and_then(|pre| pre.files.get(path));
        let found = rows_of.get(path).map(Vec::as_slice).unwrap_or_default();
        match (found, &now) {
            // Nothing lists a file that is not there.
            ([], State::Absent) => {}
            // A file this write created: listed, so an uninstall takes it
            // along. A file that was there unlisted stays unlisted.
            ([], State::File(content)) => {
                if before == Some(&State::Absent) && !path.contains(['\r', '\n']) {
                    appended.push(format!(
                        "{},sha256={},{}",
                        quote_field(path),
                        content.sha256,
                        content.size
                    ));
                } else {
                    left_rows = true;
                }
            }
            ([index], _) => {
                let body = lines[*index].body;
                let Some(claim) = Claim::of(body, &rows[*index]) else {
                    left_rows = true;
                    continue;
                };
                match (&now, before) {
                    (State::File(content), _) if claim.describes(content) => {}
                    (State::File(content), Some(State::File(was))) if claim.describes(was) => {
                        edits[*index] = Edit::Replace(claim.rewritten(body, content));
                    }
                    (State::Absent, Some(State::File(was))) if claim.describes(was) => {
                        edits[*index] = Edit::Remove;
                    }
                    _ => left_rows = true,
                }
            }
            _ => left_rows = true,
        }
    }

    let eol = lines
        .iter()
        .map(|line| line.eol)
        .find(|eol| !eol.is_empty())
        .unwrap_or("\n");
    let text = render(&lines, &edits, &appended, eol);
    let mut synced = Synced {
        rewritten: None,
        left: left_rows.then_some(Left::Rows),
    };
    if text != record.text {
        match write(&record.dist_info, text.as_bytes()).await {
            Ok(()) => synced.rewritten = Some(record.rel),
            Err(e) => synced.left = Some(Left::Unwritable(e.to_string())),
        }
    }
    synced
}

/// Replace `<dist_info>/RECORD` through the patch engine's own write: a
/// stage beside it, synced, renamed over it, so a reader or a crash finds
/// the old file or the new one, and an inode an installer's cache shares
/// keeps its bytes. A read-only directory is relaxed for the rename and
/// the file keeps its mode and owner.
async fn write(dist_info: &Path, content: &[u8]) -> std::io::Result<()> {
    let hash = compute_git_sha256_from_bytes(content);
    apply_file_patch_at(dist_info, RECORD, content, &hash)
        .await
        .map(|_ownership_warning| ())
}

fn payload(rewritten: Option<String>, advisory: Option<SidecarAdvisory>) -> Option<SidecarPayload> {
    if rewritten.is_none() && advisory.is_none() {
        return None;
    }
    Some(SidecarPayload {
        files: rewritten
            .into_iter()
            .map(|path| SidecarFile {
                path,
                action: SidecarFileAction::Rewritten,
            })
            .collect(),
        advisory,
    })
}

/// The PyPI arm of [`super::dispatch_fixup_after`]: bring the `RECORD` rows
/// of the files `patched` in line with them, `pre` being what [`snapshot`]
/// read before the write.
///
/// * `files: [<dist-info>/RECORD rewritten]` when rows were rewritten or
///   appended;
/// * the `pypi_record_stale` advisory when some row was left as it was (it
///   may ride beside `files`);
/// * `None` when every row already described its file.
///
/// Never an error: a `RECORD` that cannot be rewritten does not fail the
/// patch, which is on disk either way.
pub(crate) async fn fixup(
    package_key: &str,
    pkg_path: &Path,
    patched: &[String],
    pre: Option<&Snapshot>,
) -> Option<SidecarPayload> {
    let synced = sync(package_key, pkg_path, patched, pre).await;
    let advisory = synced.left.as_ref().map(|left| {
        let base = super::pypi_advisory_message(pkg_path);
        SidecarAdvisory {
            code: SidecarAdvisoryCode::PypiRecordStale,
            severity: SidecarSeverity::Warning,
            message: match left.why() {
                Some(why) => format!("{base} {why}"),
                None => base.to_string(),
            },
        }
    });
    payload(synced.rewritten, advisory)
}

/// The PyPI arm of [`super::dispatch_rollback_fixup`]: put the `RECORD`
/// rows of the files `rolled_back` back to the restored bytes, and remove
/// the row of a file the restore deleted, `pre` being what [`snapshot`]
/// read before the restore.
///
/// Rows apply left alone are left alone again, without a word: they never
/// described the patched bytes. The advisory is for the one case that
/// leaves `RECORD` wrong where it was right: rows that describe the
/// patched bytes and could not be written back.
pub(crate) async fn resync_after_rollback(
    package_key: &str,
    pkg_path: &Path,
    rolled_back: &[String],
    pre: Option<&Snapshot>,
) -> Option<SidecarPayload> {
    let synced = sync(package_key, pkg_path, rolled_back, pre).await;
    let advisory = match synced.left {
        Some(Left::Unwritable(e)) => Some(SidecarAdvisory {
            code: SidecarAdvisoryCode::PypiRecordStale,
            severity: SidecarSeverity::Warning,
            message: format!(
                "PyPI: .dist-info/RECORD could not be put back ({e}) and still describes the \
                 patched files. `pip install --force-reinstall` or `uv pip install \
                 --reinstall` of the package writes a new one."
            ),
        }),
        _ => None,
    };
    payload(synced.rewritten, advisory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::apply::{apply_package_patch, MismatchPolicy, PatchSources};
    use crate::patch::rollback::rollback_package_patch;
    use crate::utils::repo_root::ReadScope;

    const PURL: &str = "pkg:pypi/demo@1.0";
    const DIST_INFO: &str = "demo-1.0.dist-info";
    const RECORD_REL: &str = "demo-1.0.dist-info/RECORD";

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
    }

    /// The row an installer writes for `path` holding `bytes`.
    fn row(path: &str, bytes: &[u8]) -> String {
        format!("{path},sha256={},{}", b64(bytes), bytes.len())
    }

    fn keys(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    /// A site-packages directory holding the distribution `demo` 1.0.
    struct Site {
        _tmp: tempfile::TempDir,
        root: PathBuf,
    }

    impl Site {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("site-packages");
            Self::at(tmp, root)
        }

        fn at(tmp: tempfile::TempDir, root: PathBuf) -> Self {
            let site = Self { _tmp: tmp, root };
            site.put(
                &format!("{DIST_INFO}/METADATA"),
                b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n",
            );
            site
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.root.join(rel)
        }

        fn put(&self, rel: &str, bytes: &[u8]) {
            let path = self.path(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }

        fn set_record(&self, text: &str) {
            self.put(RECORD_REL, text.as_bytes());
        }

        fn record(&self) -> String {
            String::from_utf8(std::fs::read(self.path(RECORD_REL)).unwrap()).unwrap()
        }

        /// What an apply does around its write: snapshot, write, fixup.
        async fn apply(&self, changes: &[(&str, &[u8])]) -> Option<SidecarPayload> {
            let files = keys(&changes.iter().map(|(rel, _)| *rel).collect::<Vec<_>>());
            let pre = snapshot(PURL, &self.root, &files).await;
            for (rel, bytes) in changes {
                self.put(rel, bytes);
            }
            fixup(PURL, &self.root, &files, pre.as_ref()).await
        }

        /// What a rollback does around its restore: snapshot, restore (or
        /// delete, for `None`), resync.
        async fn roll_back(&self, changes: &[(&str, Option<&[u8]>)]) -> Option<SidecarPayload> {
            let files = keys(&changes.iter().map(|(rel, _)| *rel).collect::<Vec<_>>());
            let pre = snapshot(PURL, &self.root, &files).await;
            for (rel, bytes) in changes {
                match bytes {
                    Some(bytes) => self.put(rel, bytes),
                    None => std::fs::remove_file(self.path(rel)).unwrap(),
                }
            }
            resync_after_rollback(PURL, &self.root, &files, pre.as_ref()).await
        }

        /// Every row of `RECORD` that carries a sha256 describes the file
        /// it names: what an integrity check of the install verifies.
        /// Returns how many rows were checked.
        fn verify_hashed_rows(&self) -> usize {
            let record = self.record();
            let mut checked = 0;
            for line in record.lines() {
                let fields = parse_row(line).fields;
                let Some(digest) = fields
                    .get(1)
                    .and_then(|hash| hash.value.strip_prefix("sha256="))
                else {
                    continue;
                };
                let bytes = std::fs::read(self.path(&fields[0].value))
                    .unwrap_or_else(|e| panic!("{}: {e}", fields[0].value));
                assert_eq!(
                    digest.trim_end_matches('='),
                    b64(&bytes),
                    "{}",
                    fields[0].value
                );
                if !fields[2].value.is_empty() {
                    assert_eq!(fields[2].value, bytes.len().to_string(), "{line}");
                }
                checked += 1;
            }
            checked
        }
    }

    fn rewritten(payload: &SidecarPayload) -> Vec<(&str, SidecarFileAction)> {
        payload
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.action))
            .collect()
    }

    fn stale(payload: &SidecarPayload) -> &str {
        let advisory = payload.advisory.as_ref().expect("an advisory");
        assert_eq!(advisory.code, SidecarAdvisoryCode::PypiRecordStale);
        assert_eq!(advisory.severity, SidecarSeverity::Warning);
        &advisory.message
    }

    const ORIGINAL: &[u8] = b"def f():\n    return 'original'\n";
    const PATCHED: &[u8] = b"def f():\n    return 'patched, and longer'\n";

    /// The row of the patched file gets the new hash and size; every other
    /// byte of the file stays, the row's place included.
    #[tokio::test]
    async fn rewrites_the_row_of_the_patched_file_and_nothing_else() {
        let site = Site::new();
        site.put("demo/__init__.py", b"");
        site.put("demo/mod.py", ORIGINAL);
        let other = row("demo/__init__.py", b"");
        site.set_record(&format!(
            "{other}\n{}\n{DIST_INFO}/METADATA,sha256=stale,3\n{RECORD_REL},,\n",
            row("demo/mod.py", ORIGINAL)
        ));

        let payload = site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
        assert_eq!(
            rewritten(&payload),
            [(RECORD_REL, SidecarFileAction::Rewritten)]
        );
        assert!(payload.advisory.is_none(), "{:?}", payload.advisory);
        assert_eq!(
            site.record(),
            format!(
                "{other}\n{}\n{DIST_INFO}/METADATA,sha256=stale,3\n{RECORD_REL},,\n",
                row("demo/mod.py", PATCHED)
            ),
            "only the patched file's row changes: a row this run has no \
             business with (METADATA's stale one) is not re-hashed"
        );
    }

    /// Apply then rollback leaves `RECORD` byte for byte what it was, with
    /// LF or CRLF rows, with or without a final line terminator, over a
    /// quoted path, a padded digest, an empty size and two added files.
    #[tokio::test]
    async fn apply_then_rollback_restores_every_byte_in_every_shape() {
        for eol in ["\n", "\r\n"] {
            for final_eol in [true, false] {
                let site = Site::new();
                let quoted: &[u8] = b"quoted path\n";
                let padded: &[u8] = b"padded digest\n";
                let unsized_: &[u8] = b"no size\n";
                site.put("demo/mod.py", ORIGINAL);
                site.put("demo/a,b.py", quoted);
                site.put("demo/padded.py", padded);
                site.put("demo/unsized.py", unsized_);
                site.put("demo/untouched.py", b"untouched\n");
                let rows = [
                    "__pycache__/mod.cpython-312.pyc,,".to_string(),
                    row("demo/mod.py", ORIGINAL),
                    format!("\"demo/a,b.py\",sha256={},{}", b64(quoted), quoted.len()),
                    format!("demo/padded.py,sha256={}=,{}", b64(padded), padded.len()),
                    format!("demo/unsized.py,sha256={},", b64(unsized_)),
                    row("demo/untouched.py", b"untouched\n"),
                    format!("{RECORD_REL},,"),
                ];
                let mut original = rows.join(eol);
                if final_eol {
                    original.push_str(eol);
                }
                site.set_record(&original);
                let case = format!("eol {eol:?}, final terminator {final_eol}");

                let payload = site
                    .apply(&[
                        ("demo/mod.py", PATCHED),
                        ("demo/a,b.py", b"quoted path, patched\n"),
                        ("demo/padded.py", b"padded digest, patched\n"),
                        ("demo/unsized.py", b"no size, patched\n"),
                        ("demo/added.py", b"added by the patch\n"),
                        ("demo/added,too.py", b"added as well\n"),
                    ])
                    .await
                    .unwrap_or_else(|| panic!("{case}: nothing reported"));
                assert_eq!(
                    rewritten(&payload),
                    [(RECORD_REL, SidecarFileAction::Rewritten)],
                    "{case}"
                );
                assert!(payload.advisory.is_none(), "{case}: {:?}", payload.advisory);

                let patched = site.record();
                assert_eq!(site.verify_hashed_rows(), 7, "{case}:\n{patched}");
                // The shape of each rewritten row is the one it had.
                assert!(patched.contains("\"demo/a,b.py\",sha256="), "{case}");
                assert!(
                    patched.contains(&format!(
                        "demo/padded.py,sha256={}=,",
                        b64(b"padded digest, patched\n")
                    )),
                    "{case}:\n{patched}"
                );
                assert!(
                    patched.contains(&format!(
                        "demo/unsized.py,sha256={},{eol}",
                        b64(b"no size, patched\n")
                    )),
                    "{case}:\n{patched}"
                );
                // The added files are listed after the installer's rows,
                // a path with a comma quoted as `csv` quotes it.
                assert!(
                    patched.contains(&format!(
                        "{}{eol}\"demo/added,too.py\",sha256=",
                        row("demo/added.py", b"added by the patch\n")
                    )),
                    "{case}:\n{patched}"
                );
                assert_eq!(patched.ends_with('\n'), final_eol, "{case}");
                assert_eq!(patched.contains("\r\n"), eol == "\r\n", "{case}");
                assert_eq!(
                    patched.matches('\n').count(),
                    original.matches('\n').count() + 2,
                    "{case}: two rows added, none lost"
                );

                let payload = site
                    .roll_back(&[
                        ("demo/mod.py", Some(ORIGINAL)),
                        ("demo/a,b.py", Some(quoted)),
                        ("demo/padded.py", Some(padded)),
                        ("demo/unsized.py", Some(unsized_)),
                        ("demo/added.py", None),
                        ("demo/added,too.py", None),
                    ])
                    .await
                    .unwrap_or_else(|| panic!("{case}: rollback reported nothing"));
                assert_eq!(
                    rewritten(&payload),
                    [(RECORD_REL, SidecarFileAction::Rewritten)],
                    "{case}"
                );
                assert!(payload.advisory.is_none(), "{case}");
                assert_eq!(site.record(), original, "{case}");
            }
        }
    }

    /// An empty `RECORD` takes a row for an added file and is empty again
    /// after the rollback.
    #[tokio::test]
    async fn an_added_file_in_an_empty_record_round_trips() {
        let site = Site::new();
        site.set_record("");
        site.apply(&[("demo/added.py", b"added\n")]).await.unwrap();
        assert_eq!(
            site.record(),
            format!("{}\n", row("demo/added.py", b"added\n"))
        );
        site.roll_back(&[("demo/added.py", None)]).await.unwrap();
        assert_eq!(site.record(), "");
    }

    /// A row that is not about the bytes the patch replaced is somebody
    /// else's: `RECORD` keeps every byte and the advisory says why.
    #[tokio::test]
    async fn rows_that_do_not_describe_the_prepatch_file_are_left_alone() {
        let own = row("demo/mod.py", ORIGINAL);
        let size = ORIGINAL.len();
        let digest = b64(ORIGINAL);
        let cases = [
            ("another hash", row("demo/mod.py", b"edited by hand\n")),
            (
                "another size",
                format!("demo/mod.py,sha256={digest},{}", size + 1),
            ),
            ("no hash", "demo/mod.py,,".to_string()),
            ("no hash, a size", format!("demo/mod.py,,{size}")),
            (
                "another algorithm",
                format!("demo/mod.py,sha512={digest},{size}"),
            ),
            ("a legacy md5", format!("demo/mod.py,md5={digest},{size}")),
            ("two rows", format!("{own}\n{own}")),
            (
                "a quoted hash",
                format!("demo/mod.py,\"sha256={digest}\",{size}"),
            ),
            (
                "a size that is not plain decimal",
                format!("demo/mod.py,sha256={digest},0{size}"),
            ),
            ("four fields", format!("{own},extra")),
            ("two fields", format!("demo/mod.py,sha256={digest}")),
            (
                "two padding characters",
                format!("demo/mod.py,sha256={digest}==,{size}"),
            ),
            ("no row", "demo/other.py,,".to_string()),
        ];
        for (case, rows) in cases {
            let site = Site::new();
            site.put("demo/mod.py", ORIGINAL);
            let record = format!("{rows}\n{RECORD_REL},,\n");
            site.set_record(&record);

            let payload = site
                .apply(&[("demo/mod.py", PATCHED)])
                .await
                .unwrap_or_else(|| panic!("{case}: no advisory"));
            assert!(payload.files.is_empty(), "{case}: {:?}", payload.files);
            let message = stale(&payload);
            assert!(
                message.contains("pip check") && message.contains("were left as they are"),
                "{case}: {message}"
            );
            assert_eq!(site.record(), record, "{case}");

            // The rollback has nothing of its own to put back, and says
            // nothing.
            let payload = site.roll_back(&[("demo/mod.py", Some(ORIGINAL))]).await;
            assert!(payload.is_none(), "{case}: {payload:?}");
            assert_eq!(site.record(), record, "{case}");
        }
    }

    /// One row rewritten and one left: the record carries both the file and
    /// the advisory.
    #[tokio::test]
    async fn a_rewritten_row_beside_one_left_alone_reports_both() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        site.put("demo/edited.py", b"edited by hand\n");
        let foreign = row("demo/edited.py", b"what the wheel shipped\n");
        site.set_record(&format!("{}\n{foreign}\n", row("demo/mod.py", ORIGINAL)));

        let payload = site
            .apply(&[
                ("demo/mod.py", PATCHED),
                ("demo/edited.py", b"patched over the edit\n"),
            ])
            .await
            .unwrap();
        assert_eq!(
            rewritten(&payload),
            [(RECORD_REL, SidecarFileAction::Rewritten)]
        );
        assert!(stale(&payload).contains("were left as they are"));
        assert_eq!(
            site.record(),
            format!("{}\n{foreign}\n", row("demo/mod.py", PATCHED))
        );
    }

    /// No `RECORD` to rewrite (no `.dist-info`, one without a `RECORD`, an
    /// `.egg-info` install): the advisory, and nothing created.
    #[tokio::test]
    async fn a_distribution_without_a_record_keeps_the_advisory() {
        // A `.dist-info` with no RECORD.
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        let payload = site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
        assert!(payload.files.is_empty());
        assert!(
            stale(&payload).contains("has no .dist-info/RECORD"),
            "{}",
            stale(&payload)
        );
        assert!(!site.path(RECORD_REL).exists());

        // An `.egg-info` install, with the file list setuptools writes.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let egg = root.join("demo-1.0-py3.12.egg-info");
        std::fs::create_dir_all(&egg).unwrap();
        std::fs::write(
            egg.join("PKG-INFO"),
            "Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n",
        )
        .unwrap();
        std::fs::write(egg.join("installed-files.txt"), "../demo/mod.py\n").unwrap();
        std::fs::create_dir_all(root.join("demo")).unwrap();
        std::fs::write(root.join("demo/mod.py"), PATCHED).unwrap();
        let payload = fixup(PURL, &root, &keys(&["demo/mod.py"]), None)
            .await
            .unwrap();
        assert!(payload.files.is_empty());
        assert!(stale(&payload).contains("has no .dist-info/RECORD"));
        assert_eq!(
            std::fs::read_to_string(egg.join("installed-files.txt")).unwrap(),
            "../demo/mod.py\n"
        );

        // No metadata at all.
        let bare = tempfile::tempdir().unwrap();
        let payload = fixup(PURL, bare.path(), &keys(&["demo/mod.py"]), None)
            .await
            .unwrap();
        assert!(stale(&payload).contains("has no .dist-info/RECORD"));
    }

    /// A `RECORD` that is a link, or sits in a linked `.dist-info`, belongs
    /// to what it points into: not read through, not replaced.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_linked_record_or_dist_info_is_not_followed() {
        use std::os::unix::fs::symlink;
        let record = format!("{}\n", row("demo/mod.py", ORIGINAL));

        // The file is a link into a store.
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        let store = site.root.parent().unwrap().join("store-RECORD");
        std::fs::write(&store, &record).unwrap();
        symlink(&store, site.path(RECORD_REL)).unwrap();
        let payload = site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
        assert!(payload.files.is_empty());
        assert!(
            stale(&payload).contains("is a symbolic link or not a regular file"),
            "{}",
            stale(&payload)
        );
        assert_eq!(std::fs::read_to_string(&store).unwrap(), record);
        assert!(std::fs::symlink_metadata(site.path(RECORD_REL))
            .unwrap()
            .file_type()
            .is_symlink());

        // The directory is a link into a store.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("site-packages");
        let store = tmp.path().join("store").join(DIST_INFO);
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(root.join("demo")).unwrap();
        std::fs::write(store.join("METADATA"), "Name: demo\nVersion: 1.0\n").unwrap();
        std::fs::write(store.join(RECORD), &record).unwrap();
        symlink(&store, root.join(DIST_INFO)).unwrap();
        std::fs::write(root.join("demo/mod.py"), ORIGINAL).unwrap();
        let files = keys(&["demo/mod.py"]);
        let pre = snapshot(PURL, &root, &files).await;
        std::fs::write(root.join("demo/mod.py"), PATCHED).unwrap();
        let payload = fixup(PURL, &root, &files, pre.as_ref()).await.unwrap();
        assert!(payload.files.is_empty());
        assert!(stale(&payload).contains("is a symbolic link or not a regular file"));
        assert_eq!(std::fs::read_to_string(store.join(RECORD)).unwrap(), record);
    }

    /// A FIFO where `RECORD` should be is not opened.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_named_record_is_not_read() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        let fifo = site.path(RECORD_REL);
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let payload = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            site.apply(&[("demo/mod.py", PATCHED)]),
        )
        .await
        .expect("a FIFO must not block the fixup")
        .unwrap();
        assert!(stale(&payload).contains("not a regular file"));
    }

    /// Text that is not the CSV an installer writes is not edited line by
    /// line: a quoted field running over a line break, bytes that are not
    /// UTF-8.
    #[tokio::test]
    async fn a_record_that_is_not_installer_csv_is_left_alone() {
        let own = row("demo/mod.py", ORIGINAL);
        let cases: [(&str, Vec<u8>); 2] = [
            (
                "a field holding a line break",
                format!("\"demo/odd\nname.py\",,\n{own}\n").into_bytes(),
            ),
            (
                "not UTF-8",
                [own.as_bytes(), b"\ndemo/\xff.py,,\n"].concat(),
            ),
        ];
        for (case, record) in cases {
            let site = Site::new();
            site.put("demo/mod.py", ORIGINAL);
            site.put(RECORD_REL, &record);
            let payload = site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
            assert!(payload.files.is_empty(), "{case}");
            assert!(
                stale(&payload).contains("could not be read as the CSV file"),
                "{case}: {}",
                stale(&payload)
            );
            assert_eq!(
                std::fs::read(site.path(RECORD_REL)).unwrap(),
                record,
                "{case}"
            );
        }
    }

    /// A patch that replaces `RECORD` itself wrote the file it wants there.
    #[tokio::test]
    async fn a_patch_of_record_itself_is_not_rewritten() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        site.set_record(&format!("{}\n", row("demo/mod.py", ORIGINAL)));
        let shipped = format!("{}\n", row("demo/mod.py", b"what the patch says\n"));
        let payload = site
            .apply(&[("demo/mod.py", PATCHED), (RECORD_REL, shipped.as_bytes())])
            .await
            .unwrap();
        assert!(payload.files.is_empty());
        assert!(stale(&payload).contains("the patch replaces .dist-info/RECORD itself"));
        assert_eq!(site.record(), shipped);
    }

    /// A copy conda built keeps its `RECORD` (its record is `conda-meta`,
    /// which is not rewritten) and the advisory it always had; a wheel pip
    /// installed into the same prefix is a PyPI install and is rewritten.
    #[tokio::test]
    async fn a_conda_build_keeps_its_record_and_a_pip_install_beside_it_does_not() {
        for (installer, conda_built) in [("conda", true), ("pip", false)] {
            let tmp = tempfile::tempdir().unwrap();
            let prefix = tmp.path().join("miniconda3").join("envs").join("science");
            std::fs::create_dir_all(prefix.join("conda-meta")).unwrap();
            let root = prefix.join("lib").join("python3.13").join("site-packages");
            let site = Site::at(tmp, root);
            site.put(
                &format!("{DIST_INFO}/INSTALLER"),
                format!("{installer}\n").as_bytes(),
            );
            site.put(
                &format!("{DIST_INFO}/WHEEL"),
                b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            );
            site.put("demo/mod.py", ORIGINAL);
            let record = format!("{}\n", row("demo/mod.py", ORIGINAL));
            site.set_record(&record);

            let payload = site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
            if conda_built {
                assert!(payload.files.is_empty());
                assert_eq!(
                    stale(&payload),
                    crate::patch::sidecars::pypi_advisory_message(&site.root),
                    "the conda advisory, with nothing added"
                );
                assert_eq!(site.record(), record);
                assert!(site
                    .roll_back(&[("demo/mod.py", Some(ORIGINAL))])
                    .await
                    .is_none());
                assert_eq!(site.record(), record);
            } else {
                assert_eq!(
                    rewritten(&payload),
                    [(RECORD_REL, SidecarFileAction::Rewritten)]
                );
                assert!(payload.advisory.is_none());
                assert_eq!(site.verify_hashed_rows(), 1);
            }
        }
    }

    /// Rows that already describe the patched files are not written again
    /// and get no record.
    #[tokio::test]
    async fn rows_already_in_line_report_nothing() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        let record = format!("{}\n", row("demo/mod.py", PATCHED));
        site.set_record(&record);
        assert!(site.apply(&[("demo/mod.py", PATCHED)]).await.is_none());
        assert_eq!(site.record(), record);
    }

    /// A newer patch over an older one: the row the first apply wrote is
    /// the one the second replaces, and the rollback of the second (to the
    /// release's bytes) gives the installer's `RECORD` back.
    #[tokio::test]
    async fn a_newer_patch_over_an_older_one_follows_the_file() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        let original = format!("{}\r\n{RECORD_REL},,\r\n", row("demo/mod.py", ORIGINAL));
        site.set_record(&original);
        let newer: &[u8] = b"def f():\n    return 'patched again'\n";

        site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
        let payload = site.apply(&[("demo/mod.py", newer)]).await.unwrap();
        assert!(payload.advisory.is_none());
        assert_eq!(
            site.record(),
            format!("{}\r\n{RECORD_REL},,\r\n", row("demo/mod.py", newer))
        );

        site.roll_back(&[("demo/mod.py", Some(ORIGINAL))])
            .await
            .unwrap();
        assert_eq!(site.record(), original);
    }

    /// A `RECORD` a release without this rewrite left stale (rows of the
    /// release's bytes over patched files): a rollback leaves it alone,
    /// which is right again, and the next apply rewrites it.
    #[tokio::test]
    async fn a_record_left_stale_by_an_older_release_is_repaired_by_rollback_then_apply() {
        let site = Site::new();
        site.put("demo/mod.py", PATCHED);
        let original = format!("{}\n", row("demo/mod.py", ORIGINAL));
        site.set_record(&original);

        assert!(site
            .roll_back(&[("demo/mod.py", Some(ORIGINAL))])
            .await
            .is_none());
        assert_eq!(site.record(), original);
        assert_eq!(site.verify_hashed_rows(), 1);

        let payload = site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
        assert!(payload.advisory.is_none());
        assert_eq!(site.verify_hashed_rows(), 1);
    }

    /// A rollback that stopped between restoring the file and writing
    /// `RECORD` leaves rows of the patched bytes over the release's file.
    /// The patch is still recorded, so an apply (which finds the row
    /// already describing what it writes) followed by a rollback puts the
    /// installer's row back.
    #[tokio::test]
    async fn a_record_left_stale_by_an_interrupted_rollback_is_repaired_by_apply_then_rollback() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        site.set_record(&format!("{}\n", row("demo/mod.py", PATCHED)));

        assert!(site.apply(&[("demo/mod.py", PATCHED)]).await.is_none());
        assert_eq!(site.verify_hashed_rows(), 1);

        let payload = site
            .roll_back(&[("demo/mod.py", Some(ORIGINAL))])
            .await
            .unwrap();
        assert!(payload.advisory.is_none());
        assert_eq!(site.record(), format!("{}\n", row("demo/mod.py", ORIGINAL)));
    }

    /// Without the bytes a file held before the write, a row that
    /// disagrees with it cannot be told from one somebody else wrote: a
    /// caller that took no snapshot rewrites nothing.
    #[tokio::test]
    async fn without_a_snapshot_nothing_is_rewritten() {
        let site = Site::new();
        site.put("demo/mod.py", PATCHED);
        site.put("demo/added.py", b"added\n");
        let record = format!("{}\n", row("demo/mod.py", ORIGINAL));
        site.set_record(&record);
        let payload = fixup(
            PURL,
            &site.root,
            &keys(&["demo/mod.py", "demo/added.py"]),
            None,
        )
        .await
        .unwrap();
        assert!(payload.files.is_empty());
        assert!(stale(&payload).contains("were left as they are"));
        assert_eq!(site.record(), record);
    }

    /// Patch keys arrive with the `package/` prefix of the patch service;
    /// a key that leaves the package names no row.
    #[tokio::test]
    async fn keys_are_normalized_and_kept_inside_the_package() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        std::fs::write(site.root.parent().unwrap().join("outside.py"), b"outside").unwrap();
        site.set_record(&format!("{}\n", row("demo/mod.py", ORIGINAL)));

        let files = keys(&["package/demo/mod.py", "../outside.py"]);
        let pre = snapshot(PURL, &site.root, &files).await.unwrap();
        assert_eq!(
            pre.files.keys().collect::<Vec<_>>(),
            ["demo/mod.py"],
            "the escaping key is never read"
        );
        site.put("demo/mod.py", PATCHED);
        let payload = fixup(PURL, &site.root, &files, Some(&pre)).await.unwrap();
        assert!(payload.advisory.is_none());
        assert_eq!(site.record(), format!("{}\n", row("demo/mod.py", PATCHED)));
    }

    #[tokio::test]
    async fn snapshot_reads_pypi_packages_only() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        let files = keys(&["demo/mod.py", "demo/added.py"]);
        assert!(snapshot("pkg:npm/demo@1.0.0", &site.root, &files)
            .await
            .is_none());
        let pre = snapshot(PURL, &site.root, &files).await.unwrap();
        assert_eq!(pre.files["demo/mod.py"], State::File(Content::of(ORIGINAL)));
        assert_eq!(pre.files["demo/added.py"], State::Absent);
    }

    // ── through the patch engine ─────────────────────────────────────

    fn git_hash(bytes: &[u8]) -> String {
        compute_git_sha256_from_bytes(bytes)
    }

    /// The whole life of a patch through `apply_package_patch` and
    /// `rollback_package_patch`, over a `RECORD` as pip writes it (CRLF):
    /// a dry run writes nothing, the apply rewrites the row of the patched
    /// file and lists the added one, a second apply finds nothing to do,
    /// and the rollback gives back every byte.
    #[tokio::test]
    async fn the_engine_rewrites_on_apply_and_restores_on_rollback() {
        let site = Site::new();
        site.put("demo/__init__.py", b"");
        site.put("demo/mod.py", ORIGINAL);
        let original = format!(
            "{}\r\n{}\r\n{RECORD_REL},,\r\n",
            row("demo/__init__.py", b""),
            row("demo/mod.py", ORIGINAL)
        );
        site.set_record(&original);
        let added: &[u8] = b"# a module the patch adds\n";

        let blobs = site.root.parent().unwrap().join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        for bytes in [ORIGINAL, PATCHED, added] {
            std::fs::write(blobs.join(git_hash(bytes)), bytes).unwrap();
        }
        let files = HashMap::from([
            (
                "package/demo/mod.py".to_string(),
                PatchFileInfo {
                    before_hash: git_hash(ORIGINAL),
                    after_hash: git_hash(PATCHED),
                },
            ),
            (
                "package/demo/_added.py".to_string(),
                PatchFileInfo {
                    before_hash: String::new(),
                    after_hash: git_hash(added),
                },
            ),
        ]);
        let sources = PatchSources::blobs_only(&blobs);
        let apply = |dry_run: bool| {
            apply_package_patch(
                ReadScope::Workspace,
                PURL,
                &site.root,
                &files,
                &sources,
                dry_run,
                MismatchPolicy::Strict,
            )
        };

        let result = apply(true).await;
        assert!(result.success, "{:?}", result.error);
        assert!(result.sidecar.is_none());
        assert_eq!(site.record(), original, "a dry run writes nothing");

        let result = apply(false).await;
        assert!(result.success, "{:?}", result.error);
        let sidecar = result.sidecar.expect("the RECORD rewrite is reported");
        assert_eq!(sidecar.ecosystem, "pypi");
        assert_eq!(
            sidecar.files,
            [SidecarFile {
                path: RECORD_REL.to_string(),
                action: SidecarFileAction::Rewritten,
            }]
        );
        assert!(sidecar.advisory.is_none(), "{:?}", sidecar.advisory);
        let patched = site.record();
        assert_eq!(
            patched,
            format!(
                "{}\r\n{}\r\n{RECORD_REL},,\r\n{}\r\n",
                row("demo/__init__.py", b""),
                row("demo/mod.py", PATCHED),
                row("demo/_added.py", added)
            )
        );
        assert_eq!(site.verify_hashed_rows(), 3);

        // Already patched: nothing written, nothing reported, nothing
        // changed.
        let result = apply(false).await;
        assert!(result.success, "{:?}", result.error);
        assert!(result.files_patched.is_empty());
        assert!(result.sidecar.is_none(), "{:?}", result.sidecar);
        assert_eq!(site.record(), patched);

        let rollback = |dry_run: bool| {
            rollback_package_patch(
                ReadScope::Workspace,
                PURL,
                &site.root,
                &files,
                &blobs,
                dry_run,
            )
        };
        let result = rollback(true).await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(site.record(), patched, "a dry run writes nothing");

        let result = rollback(false).await;
        assert!(result.success, "{:?}", result.error);
        let sidecar = result.sidecar.expect("the RECORD restore is reported");
        assert_eq!(
            sidecar.files,
            [SidecarFile {
                path: RECORD_REL.to_string(),
                action: SidecarFileAction::Rewritten,
            }]
        );
        assert!(sidecar.advisory.is_none());
        assert_eq!(site.record(), original);
        assert!(!site.path("demo/_added.py").exists());

        // Already original: nothing to put back.
        let result = rollback(false).await;
        assert!(result.success, "{:?}", result.error);
        assert!(result.sidecar.is_none());
        assert_eq!(site.record(), original);
    }

    /// A newer patch applied over an older one, through the engine: the
    /// file holds the older patch's bytes (content a Socket patch wrote, so
    /// it gives way), and so does its row, which is therefore the engine's
    /// to rewrite. Rolling the newer patch back returns the release's
    /// bytes and the installer's `RECORD`.
    #[tokio::test]
    async fn the_engine_follows_a_newer_patch_over_an_older_one() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        let original = format!("{}\n{RECORD_REL},,\n", row("demo/mod.py", ORIGINAL));
        site.set_record(&original);
        let newer: &[u8] = b"def f():\n    return 'patched again'\n";

        let blobs = site.root.parent().unwrap().join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        for bytes in [ORIGINAL, PATCHED, newer] {
            std::fs::write(blobs.join(git_hash(bytes)), bytes).unwrap();
        }
        let sources = PatchSources::blobs_only(&blobs);
        let patch_to = |after: &[u8]| {
            HashMap::from([(
                "demo/mod.py".to_string(),
                PatchFileInfo {
                    before_hash: git_hash(ORIGINAL),
                    after_hash: git_hash(after),
                },
            )])
        };

        let older = patch_to(PATCHED);
        let result = apply_package_patch(
            ReadScope::Workspace,
            PURL,
            &site.root,
            &older,
            &sources,
            false,
            MismatchPolicy::SocketContent,
        )
        .await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            site.record(),
            format!("{}\n{RECORD_REL},,\n", row("demo/mod.py", PATCHED))
        );

        let update = patch_to(newer);
        let result = apply_package_patch(
            ReadScope::Workspace,
            PURL,
            &site.root,
            &update,
            &sources,
            false,
            MismatchPolicy::SocketContent,
        )
        .await;
        assert!(result.success, "{:?}", result.error);
        let sidecar = result.sidecar.expect("the RECORD rewrite is reported");
        assert!(sidecar.advisory.is_none(), "{:?}", sidecar.advisory);
        assert_eq!(std::fs::read(site.path("demo/mod.py")).unwrap(), newer);
        assert_eq!(
            site.record(),
            format!("{}\n{RECORD_REL},,\n", row("demo/mod.py", newer))
        );

        let result = rollback_package_patch(
            ReadScope::Workspace,
            PURL,
            &site.root,
            &update,
            &blobs,
            false,
        )
        .await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(std::fs::read(site.path("demo/mod.py")).unwrap(), ORIGINAL);
        assert_eq!(site.record(), original);
    }

    /// The `RECORD` keeps its mode, and no stage or set-aside copy is left
    /// in the `.dist-info`.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_rewrite_keeps_the_mode_and_leaves_no_stage_behind() {
        use std::os::unix::fs::PermissionsExt;
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        site.set_record(&format!("{}\n", row("demo/mod.py", ORIGINAL)));
        let record = site.path(RECORD_REL);
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o640)).unwrap();

        site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
        assert_eq!(
            std::fs::metadata(&record).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let mut names: Vec<String> = std::fs::read_dir(site.path(DIST_INFO))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["METADATA", "RECORD"]);
    }
}
