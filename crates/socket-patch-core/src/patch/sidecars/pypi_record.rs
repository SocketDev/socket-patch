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
//! So an apply brings the rows of the patched files in line with them, and
//! a rollback puts them back. Only a row that is known to be about the
//! bytes the patch replaced is touched:
//!
//! - What each file held on the other side of the change is known
//!   ([`Snapshot`]): read from the disk, before the write, for a file this
//!   run writes; taken from the patch record for a file an earlier run
//!   already brought to its target (the stored blob the record names, or
//!   "no file" for one the patch adds).
//! - A row that already describes the file is left alone. A row that
//!   describes the other side gets the new hash and size written into
//!   those two fields, in place: the path as written, the quoting, `=`
//!   padding, an empty size, the line terminator and the row's position
//!   are all kept. A file the patch adds gets a row appended: one this
//!   run created, and one found there already with the patched bytes and
//!   no row (an interrupted run wrote it, or anything else did: a
//!   patch-added file at its patched content is the patch's, as it is to
//!   the rollback, which deletes it). A row that describes a file the
//!   restore deleted is removed. Append and remove are inverses, so an
//!   apply followed by a rollback leaves `RECORD` byte for byte what it
//!   was.
//! - Every other row is somebody else's state and stays as it is: a hash
//!   that matches neither side, another algorithm, no hash, a size that
//!   disagrees, two rows for one path, no row for a file the patch
//!   replaces (or adds over a file that held other bytes).
//!
//! The new `RECORD` is planned before the package's write is committed
//! ([`plan`]) and staged in that same write, as a change the package is
//! whole without ([`Plan::stage`]): it is covered by the device flush the
//! patched files get, renamed right behind them, and put back with them if
//! the write is undone, and a failure to rename it fails nothing. A run
//! that writes no file (every file already patched, or already restored)
//! still checks the rows and repairs them ([`recheck`]): the run before it
//! may have stopped between its last file and `RECORD`.
//!
//! Nothing here fails a patch. A `RECORD` that is missing, linked, not the
//! CSV an installer writes or not writable is left exactly as it is, and
//! apply reports the `pypi_record_stale` advisory it always did, with the
//! reason. A copy conda built is recorded in the environment's
//! `conda-meta`, which is not rewritten, so its `RECORD` is not either.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use sha2::{Digest, Sha256};

use super::{
    SidecarAdvisory, SidecarAdvisoryCode, SidecarFile, SidecarFileAction, SidecarRecord,
    SidecarSeverity,
};
use crate::crawlers::Ecosystem;
use crate::hash::git_sha256::compute_git_sha256_from_bytes;
use crate::patch::apply::{
    is_missing_path, is_safe_relative_subpath, is_valid_blob_hash, normalize_file_path,
    read_blob_entry, stage_optional_change, sweep_optional_leftovers, write_optional_change,
    PackageWrite, PatchSources,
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

/// What the file a patch record names by the git-blob hash `hash` holds:
/// no file for an empty hash (the patch adds it), else the stored blob
/// (the in-memory overlay first). `None` when the blob is not stored, or
/// does not hold the bytes its name promises.
async fn recorded_state(sources: &PatchSources<'_>, hash: &str) -> Option<State> {
    if hash.is_empty() {
        return Some(State::Absent);
    }
    if !is_valid_blob_hash(hash) {
        return None;
    }
    let stored;
    let bytes: &[u8] = match sources.mem_blobs.and_then(|blobs| blobs.get(hash)) {
        Some(bytes) => bytes,
        None => {
            stored = read_blob_entry(&sources.blobs_path.join(hash)).await.ok()?;
            &stored
        }
    };
    (compute_git_sha256_from_bytes(bytes) == hash).then(|| State::File(Content::of(bytes)))
}

/// What the files of a patch held on the other side of this run's change,
/// and what the ones it is writing will hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The files this run is about to write, as the disk held them.
    was: HashMap<String, State>,
    /// The files already at their target, by the git-blob hash the patch
    /// record gives their other side (empty: no file). The blob is read
    /// only when a row needs judging.
    recorded: HashMap<String, String>,
    /// What the files this run is writing hold once its write is
    /// committed.
    will: HashMap<String, State>,
}

/// What each file of a patch of the site-packages directory `pkg_path`
/// held, or holds per the patch record, on the other side of this run's
/// change. Call it before the write (apply) or before the restore
/// (rollback).
///
/// * `to_write`: the patch-file keys (`package/` prefix allowed) this run
///   is about to write. They are read now.
/// * `at_target`: the keys already at their target, each with the
///   git-blob hash of its other side in the patch record: `beforeHash` for
///   an apply (empty for a file the patch adds), `afterHash` for a
///   rollback.
///
/// `None` for a package that is not a PyPI one.
pub async fn snapshot(
    package_key: &str,
    pkg_path: &Path,
    to_write: &[String],
    at_target: &[(String, String)],
) -> Option<Snapshot> {
    if Ecosystem::from_purl(package_key) != Some(Ecosystem::Pypi) {
        return None;
    }
    let mut out = Snapshot::default();
    for rel in record_paths(to_write) {
        if let Some(state) = state_of(pkg_path, &rel).await {
            out.was.insert(rel, state);
        }
    }
    for (key, hash) in at_target {
        if let Some(rel) = record_paths(std::slice::from_ref(key)).pop() {
            out.recorded.entry(rel).or_insert_with(|| hash.clone());
        }
    }
    Some(out)
}

impl Snapshot {
    /// The write this run is staging gives the patch file `key` the bytes
    /// `content`.
    pub fn will_hold(&mut self, key: &str, content: &[u8]) {
        if let Some(rel) = record_paths(&[key.to_string()]).pop() {
            self.will.insert(rel, State::File(Content::of(content)));
        }
    }

    /// The write this run is staging removes the patch file `key`.
    pub fn will_be_gone(&mut self, key: &str) {
        if let Some(rel) = record_paths(&[key.to_string()]).pop() {
            self.will.insert(rel, State::Absent);
        }
    }
}

/// What is known of the bytes a file held on the other side.
enum Was {
    Known(State),
    /// The patch record names them, and the blob is not stored.
    BlobMissing,
    /// A caller that took no snapshot of this file.
    Unknown,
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
    /// Some row was not about the bytes the patch replaced.
    Rows,
    /// A row does not describe a file an earlier run brought to its
    /// target, and the blob that says what the file held is not stored.
    Earlier,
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
            Left::Earlier => "RECORD rows of files an earlier run patched do not describe \
                              them, and were left as they are: the bytes those files held \
                              before the patch are not in .socket/blobs to check the rows \
                              against. `socket-patch rollback --preserve-state` followed by \
                              `socket-patch apply` rewrites them."
                .to_string(),
            Left::Unwritable(e) => {
                format!("RECORD was not rewritten: it could not be written ({e}).")
            }
        })
    }
}

/// An installed distribution's `RECORD`: where it is.
struct Located {
    dist_info: PathBuf,
    /// `<name>-<version>.dist-info/RECORD`, as its own row names it.
    rel: String,
}

/// Whether the patch-file path `path` is the `RECORD` at `rel` (both
/// relative to site-packages), however it is spelled: compared component
/// by component, without regard to case, since a patch key need not spell
/// the `.dist-info` as the directory is named and most file systems these
/// run on fold case. Two different files that differ only in case count
/// as the same, which costs a rewrite and never a file.
fn same_record_path(path: &str, rel: &str) -> bool {
    let components = |path: &str| -> Vec<String> {
        path.split(['/', '\\'])
            .filter(|part| !part.is_empty() && *part != ".")
            .map(str::to_lowercase)
            .collect()
    };
    components(path) == components(rel)
}

/// The `.dist-info` directory of `name` at `version` in `site`, found
/// through its `METADATA` (the directory's name is not canonical).
async fn dist_info_dir(site: &Path, name: &str, version: &str) -> Option<PathBuf> {
    crate::patch::conda_copy::metadata_dir(site, name, version)
        .await
        .filter(|dir| {
            dir.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".dist-info"))
        })
}

/// Where the `RECORD` of the distribution `package_key` names in `site`
/// is (the purl may carry qualifiers). Nothing is read or changed.
async fn locate(package_key: &str, site: &Path) -> Result<Located, Left> {
    let (name, version) =
        parse_pypi_purl(strip_purl_qualifiers(package_key)).ok_or(Left::NoRecord)?;
    let dist_info = dist_info_dir(site, &name, &version)
        .await
        .ok_or(Left::NoRecord)?;
    let dir_name = dist_info
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Left::NoRecord)?
        .to_string();
    Ok(Located {
        dist_info,
        rel: format!("{dir_name}/{RECORD}"),
    })
}

/// The text of the `RECORD` in `dist_info`. What an interrupted rewrite
/// of its rows left there (its stage, its set-aside original) is removed
/// on the way: an uninstall removes what `RECORD` lists, so such a file
/// would keep the directory, and with it the distribution, listed as
/// installed. The rewrite is staged under names of its own, so this never
/// takes the stage of a `RECORD` that is a file of a patch.
///
/// Only for a `RECORD` the patch does not replace itself (see [`plan`]).
async fn read_record(dist_info: &Path) -> Result<String, Left> {
    // Neither the directory nor the file is followed through a link: a
    // linked `RECORD` belongs to whatever it points into (an installer's
    // cache, another environment), not to this copy.
    match tokio::fs::symlink_metadata(dist_info).await {
        Ok(meta) if meta.is_dir() => {}
        _ => return Err(Left::NotRegular),
    }
    sweep_optional_leftovers(dist_info, RECORD).await;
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
    String::from_utf8(bytes).map_err(|_| Left::Unreadable)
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

    /// Whether the claim is about the file as `state` has it. No claim is
    /// about a file that is not there.
    fn is_about(&self, state: &State) -> bool {
        matches!(state, State::File(content) if self.describes(content))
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

/// The `RECORD` a plan writes.
#[derive(Debug, PartialEq, Eq)]
struct Rewrite {
    dist_info: PathBuf,
    /// Relative to site-packages.
    rel: String,
    text: String,
}

/// What a run does to the `RECORD` of one package, decided before the
/// run's write is committed (see [`plan`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The new `RECORD`, when a row changes.
    rewrite: Option<Rewrite>,
    /// Why some row is left as it is.
    left: Option<Left>,
    /// Whether a row that is left makes a sha256 claim its file does not
    /// meet (or lists a file that is gone): `RECORD` is wrong about that
    /// file, not merely silent.
    stale: bool,
    /// Why the new `RECORD` could not be staged.
    failure: Option<String>,
}

impl Plan {
    fn left(left: Left) -> Self {
        Self {
            left: Some(left),
            ..Self::default()
        }
    }
}

/// Decide what becomes of the rows of `files` in the `RECORD` of
/// `package_key`'s copy in `site`: each file as the run leaves it (what
/// `pre` says it will hold, else what the disk holds) against what it held
/// on the other side (`pre`; `sources` for the blobs the patch record
/// names). See the module docs for the rule. Nothing is written, except
/// that leftovers of an interrupted `RECORD` write are removed. Call it
/// once for a package's write, before [`Plan::stage`]: a second call would
/// take the first one's staged `RECORD` for such a leftover.
pub(crate) async fn plan(
    package_key: &str,
    site: &Path,
    files: &[String],
    pre: &Snapshot,
    sources: Option<&PatchSources<'_>>,
) -> Plan {
    let paths = record_paths(files);
    if paths.is_empty() {
        return Plan::default();
    }
    if crate::patch::conda_copy::conda_build(package_key, site)
        .await
        .is_some()
    {
        return Plan::left(Left::CondaBuild);
    }
    let record = match locate(package_key, site).await {
        Ok(record) => record,
        Err(left) => return Plan::left(left),
    };
    // Decided before anything in the `.dist-info` is looked at: the engine
    // has staged the patch's files by now, and when `RECORD` is one of
    // them its stage sits there. Nothing in the directory is removed, and
    // no second `RECORD` is planned over the one the patch writes.
    if paths.iter().any(|path| same_record_path(path, &record.rel)) {
        return Plan::left(Left::PatchedRecord);
    }
    let record_text = match read_record(&record.dist_info).await {
        Ok(text) => text,
        Err(left) => return Plan::left(left),
    };

    let lines = split_lines(&record_text);
    let wanted: HashSet<&str> = paths.iter().map(String::as_str).collect();
    let mut rows: Vec<Row> = Vec::with_capacity(lines.len());
    let mut rows_of: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, line) in lines.iter().enumerate() {
        let row = parse_row(line.body);
        // A quoted field left open holds a line break: the rows are not
        // the lines, and a line-wise edit could cut one in two.
        if row.unterminated {
            return Plan::left(Left::Unreadable);
        }
        let path = record_path(&row.fields[0].value);
        if wanted.contains(&*path) {
            rows_of.entry(path.into_owned()).or_default().push(index);
        }
        rows.push(row);
    }

    // What `path` held on the other side. The blob of a file an earlier
    // run brought to its target is read here, when a row needs it, not
    // for every file of every run.
    let was = |path: &str| {
        let on_disk = pre.was.get(path).cloned();
        let recorded = pre.recorded.get(path).cloned();
        async move {
            match (on_disk, recorded, sources) {
                (Some(state), _, _) => Was::Known(state),
                (None, Some(hash), Some(sources)) => match recorded_state(sources, &hash).await {
                    Some(state) => Was::Known(state),
                    None => Was::BlobMissing,
                },
                (None, Some(_), None) => Was::BlobMissing,
                (None, None, _) => Was::Unknown,
            }
        }
    };

    let mut edits: Vec<Edit> = lines.iter().map(|_| Edit::Keep).collect();
    let mut appended: Vec<String> = Vec::new();
    // A row that is left: one that makes a claim its file does not meet
    // (`stale`), or one nothing can be said about (`unjudged`).
    let (mut stale, mut unjudged, mut earlier) = (false, false, false);
    for path in &paths {
        let now = match pre.will.get(path) {
            Some(state) => Some(state.clone()),
            None => state_of(site, path).await,
        };
        let Some(now) = now else {
            unjudged = true;
            continue;
        };
        let found = rows_of.get(path).map(Vec::as_slice).unwrap_or_default();
        match (found, &now) {
            // Nothing lists a file that is not there.
            ([], State::Absent) => {}
            // A file the patch adds: listed, so an uninstall takes it
            // along. That is one this run creates (the disk held none), and
            // one already at its target that the record says the patch
            // adds, whoever wrote it. A file that held other bytes, or that
            // the patch replaces, stays unlisted.
            ([], State::File(content)) => {
                if matches!(was(path).await, Was::Known(State::Absent))
                    && !path.contains(['\r', '\n'])
                {
                    appended.push(format!(
                        "{},sha256={},{}",
                        quote_field(path),
                        content.sha256,
                        content.size
                    ));
                } else {
                    unjudged = true;
                }
            }
            ([index], _) => {
                let body = lines[*index].body;
                let Some(claim) = Claim::of(body, &rows[*index]) else {
                    unjudged = true;
                    continue;
                };
                if claim.is_about(&now) {
                    continue;
                }
                // The row is about other bytes. It is the patch's to
                // change only when they are what the file held before.
                match (was(path).await, &now) {
                    (Was::Known(held), State::File(content)) if claim.is_about(&held) => {
                        edits[*index] = Edit::Replace(claim.rewritten(body, content));
                    }
                    (Was::Known(held), State::Absent) if claim.is_about(&held) => {
                        edits[*index] = Edit::Remove;
                    }
                    (Was::BlobMissing, _) => (stale, earlier) = (true, true),
                    _ => stale = true,
                }
            }
            // Two rows for one path are never rewritten.
            (several, _) => {
                let claims: Vec<Option<Claim<'_>>> = several
                    .iter()
                    .map(|index| Claim::of(lines[*index].body, &rows[*index]))
                    .collect();
                if claims.iter().flatten().any(|claim| !claim.is_about(&now)) {
                    stale = true;
                } else if claims.iter().any(Option::is_none) {
                    unjudged = true;
                }
            }
        }
    }

    let eol = lines
        .iter()
        .map(|line| line.eol)
        .find(|eol| !eol.is_empty())
        .unwrap_or("\n");
    let text = render(&lines, &edits, &appended, eol);
    Plan {
        rewrite: (text != record_text).then_some(Rewrite {
            dist_info: record.dist_info,
            rel: record.rel,
            text,
        }),
        left: if earlier {
            Some(Left::Earlier)
        } else {
            (stale || unjudged).then_some(Left::Rows)
        },
        stale,
        failure: None,
    }
}

/// Which run a [`Plan`] is reported for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    /// An apply that wrote files.
    Applied,
    /// An apply that found every file already patched.
    AlreadyApplied,
    /// A rollback, whether it restored files or found them all restored.
    RolledBack,
}

impl Plan {
    /// Stage the new `RECORD` in `write`, the write of the package's own
    /// files, as a change the package is whole without: it shares their
    /// device flush, is renamed right behind them and goes back with them
    /// if the write is undone, and when it cannot be staged or renamed the
    /// write goes on (the reason is reported by [`Plan::applied`] /
    /// [`Plan::rolled_back`]). A warning of the stage (an owner that could
    /// not be kept) joins the package's `warnings`.
    pub(crate) async fn stage(
        &mut self,
        write: PackageWrite,
        warnings: &mut Vec<String>,
    ) -> PackageWrite {
        let Some(rewrite) = &self.rewrite else {
            return write;
        };
        let content = rewrite.text.clone().into_bytes();
        let (write, staged) =
            stage_optional_change(write, &rewrite.dist_info, RECORD, content).await;
        match staged {
            Ok(warning) => warnings.extend(warning),
            Err(e) => self.failure = Some(e.to_string()),
        }
        write
    }

    /// Write the new `RECORD` on its own, for a run that writes no other
    /// file: the same optional change, in a write that holds nothing else
    /// (a stage beside it, synced, renamed over it, so a reader or a crash
    /// finds the old file or the new one, and an inode an installer's
    /// cache shares keeps its bytes; a read-only directory is relaxed for
    /// the rename and the file keeps its mode and owner). Returns the
    /// write's warnings.
    async fn write(&mut self) -> Option<String> {
        let rewrite = self.rewrite.as_ref()?;
        let content = rewrite.text.clone().into_bytes();
        match write_optional_change(&rewrite.dist_info, RECORD, content).await {
            Ok(warnings) => (!warnings.is_empty()).then(|| warnings.join("; ")),
            Err(why) => {
                self.failure = Some(why);
                None
            }
        }
    }

    /// The record of an apply that wrote files, for `sidecars[]`:
    /// `files: [<dist-info>/RECORD rewritten]` when rows were rewritten or
    /// appended, with the `pypi_record_stale` advisory beside it (or
    /// alone) when some row was left as it was. `failed` is why the
    /// committed write could not rename the staged `RECORD`
    /// ([`PackageWrite::optional_failure`]). With every row in line, a
    /// copy in a conda or pixi prefix gets the note that a reinstall
    /// reverts the patch; any other copy gets nothing.
    pub(crate) fn applied(
        self,
        package_key: &str,
        pkg_path: &Path,
        failed: Option<String>,
    ) -> Option<SidecarRecord> {
        self.report(package_key, pkg_path, Run::Applied, failed)
    }

    /// The record of a rollback that restored files: the same `files`,
    /// and the advisory when rows that describe the patched files could
    /// not be written back, or a row still does not describe its restored
    /// file.
    pub(crate) fn rolled_back(
        self,
        package_key: &str,
        pkg_path: &Path,
        failed: Option<String>,
    ) -> Option<SidecarRecord> {
        self.report(package_key, pkg_path, Run::RolledBack, failed)
    }

    fn report(
        self,
        package_key: &str,
        pkg_path: &Path,
        run: Run,
        failed: Option<String>,
    ) -> Option<SidecarRecord> {
        let failure = self.failure.or(failed);
        let rewritten = match (&self.rewrite, &failure) {
            (Some(rewrite), None) => Some(rewrite.rel.clone()),
            _ => None,
        };
        let stale = |message: String| SidecarAdvisory {
            code: SidecarAdvisoryCode::PypiRecordStale,
            severity: SidecarSeverity::Warning,
            message,
        };
        let left = match (failure, &self.rewrite) {
            (Some(e), Some(_)) => Some(Left::Unwritable(e)),
            _ => self.left,
        };
        let after_apply = |left: &Left| {
            let base = super::pypi_advisory_message(pkg_path);
            stale(match left.why() {
                Some(why) => format!("{base} {why}"),
                None => base.to_string(),
            })
        };
        let advisory = match (run, &left) {
            (Run::Applied, Some(left)) => Some(after_apply(left)),
            (Run::Applied, None) => {
                super::pypi_reinstall_note(pkg_path).map(|message| SidecarAdvisory {
                    code: SidecarAdvisoryCode::PypiReinstallReverts,
                    severity: SidecarSeverity::Info,
                    message: message.to_string(),
                })
            }
            // Nothing was written this run: only what is wrong is said,
            // not what an earlier apply already said and left alone.
            (Run::AlreadyApplied, Some(left @ Left::Unwritable(_))) => Some(after_apply(left)),
            (Run::AlreadyApplied, Some(left)) if self.stale => Some(after_apply(left)),
            (Run::AlreadyApplied, _) => None,
            (Run::RolledBack, Some(Left::Unwritable(e))) => Some(stale(format!(
                "PyPI: .dist-info/RECORD could not be put back ({e}) and still describes the \
                 patched files. `pip install --force-reinstall` or `uv pip install \
                 --reinstall` of the package writes a new one."
            ))),
            (Run::RolledBack, _) if self.stale => Some(stale(
                "PyPI: .dist-info/RECORD rows of restored files do not describe them, and \
                 were left as they are: they did not describe the patched files either, or \
                 the patched bytes are not in .socket/blobs to check them against. `pip \
                 install --force-reinstall` or `uv pip install --reinstall` of the package \
                 writes a new RECORD."
                    .to_string(),
            )),
            (Run::RolledBack, _) => None,
        };
        if rewritten.is_none() && advisory.is_none() {
            return None;
        }
        Some(SidecarRecord {
            purl: package_key.to_string(),
            ecosystem: Ecosystem::Pypi.cli_name().to_string(),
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
}

/// Plan, write and report in one step, for a run whose files are already
/// on disk. Returns the record and the write's warning.
async fn sync(
    package_key: &str,
    pkg_path: &Path,
    files: &[String],
    pre: &Snapshot,
    sources: Option<&PatchSources<'_>>,
    run: Run,
) -> (Option<SidecarRecord>, Option<String>) {
    let mut plan = plan(package_key, pkg_path, files, pre, sources).await;
    let warning = plan.write().await;
    (plan.report(package_key, pkg_path, run, None), warning)
}

/// The PyPI arm of [`super::dispatch_fixup_with`], for a caller outside
/// the patch engine that has already written `patched` and took no
/// [`Snapshot`]: rows that describe the files are confirmed, and nothing
/// is rewritten (no row can be shown to be about the bytes that were
/// replaced), so every other row is the `pypi_record_stale` advisory.
///
/// Never an error: a `RECORD` that cannot be rewritten does not fail the
/// patch, which is on disk either way.
pub(crate) async fn fixup(
    package_key: &str,
    pkg_path: &Path,
    patched: &[String],
) -> Option<SidecarRecord> {
    let (record, _) = sync(
        package_key,
        pkg_path,
        patched,
        &Snapshot::default(),
        None,
        Run::Applied,
    )
    .await;
    record
}

/// Bring `RECORD` in line with files that already hold their target bytes:
/// `at_target` were all already patched (`rolled_back: false`) or already
/// original (`true`) when this run looked, so it writes none of them. The
/// run before it may have stopped between its last file and `RECORD`, or
/// have been one of a release that left `RECORD` alone.
///
/// `at_target` pairs each patch-file key with the git-blob hash of its
/// other side in the patch record (see [`snapshot`]). A row is repaired
/// when the stored blob shows it is about the bytes the patch replaced; a
/// row that makes a claim its file does not meet and cannot be repaired
/// is the `pypi_record_stale` advisory, on every such run. Rows that are
/// in line, and a `RECORD` there is nothing to say about (none, a copy
/// conda built), report nothing.
///
/// Returns the record for `sidecars[]` and the warning of the write.
pub(crate) async fn recheck(
    package_key: &str,
    pkg_path: &Path,
    at_target: &[(String, String)],
    sources: &PatchSources<'_>,
    rolled_back: bool,
) -> (Option<SidecarRecord>, Option<String>) {
    let Some(pre) = snapshot(package_key, pkg_path, &[], at_target).await else {
        return (None, None);
    };
    let files: Vec<String> = at_target.iter().map(|(key, _)| key.clone()).collect();
    let run = if rolled_back {
        Run::RolledBack
    } else {
        Run::AlreadyApplied
    };
    sync(package_key, pkg_path, &files, &pre, Some(sources), run).await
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
        async fn apply(&self, changes: &[(&str, &[u8])]) -> Option<SidecarRecord> {
            let files = keys(&changes.iter().map(|(rel, _)| *rel).collect::<Vec<_>>());
            let pre = snapshot(PURL, &self.root, &files, &[]).await.unwrap();
            for (rel, bytes) in changes {
                self.put(rel, bytes);
            }
            sync(PURL, &self.root, &files, &pre, None, Run::Applied)
                .await
                .0
        }

        /// What a rollback does around its restore: snapshot, restore (or
        /// delete, for `None`), resync.
        async fn roll_back(&self, changes: &[(&str, Option<&[u8]>)]) -> Option<SidecarRecord> {
            let files = keys(&changes.iter().map(|(rel, _)| *rel).collect::<Vec<_>>());
            let pre = snapshot(PURL, &self.root, &files, &[]).await.unwrap();
            for (rel, bytes) in changes {
                match bytes {
                    Some(bytes) => self.put(rel, bytes),
                    None => std::fs::remove_file(self.path(rel)).unwrap(),
                }
            }
            sync(PURL, &self.root, &files, &pre, None, Run::RolledBack)
                .await
                .0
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

    fn rewritten(payload: &SidecarRecord) -> Vec<(&str, SidecarFileAction)> {
        payload
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.action))
            .collect()
    }

    fn stale(payload: &SidecarRecord) -> &str {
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
    /// else's: `RECORD` keeps every byte and the advisory says why. The
    /// rollback leaves it again, and says so when the row is wrong about
    /// the restored file too (a sha256 the file does not have), not when
    /// it makes no claim that can be checked.
    #[tokio::test]
    async fn rows_that_do_not_describe_the_prepatch_file_are_left_alone() {
        let own = row("demo/mod.py", ORIGINAL);
        let size = ORIGINAL.len();
        let digest = b64(ORIGINAL);
        // (case, rows, whether a row is wrong about the restored file)
        let cases = [
            (
                "another hash",
                row("demo/mod.py", b"edited by hand\n"),
                true,
            ),
            (
                "another size",
                format!("demo/mod.py,sha256={digest},{}", size + 1),
                true,
            ),
            ("no hash", "demo/mod.py,,".to_string(), false),
            ("no hash, a size", format!("demo/mod.py,,{size}"), false),
            (
                "another algorithm",
                format!("demo/mod.py,sha512={digest},{size}"),
                false,
            ),
            (
                "a legacy md5",
                format!("demo/mod.py,md5={digest},{size}"),
                false,
            ),
            ("two rows", format!("{own}\n{own}"), false),
            (
                "a quoted hash",
                format!("demo/mod.py,\"sha256={digest}\",{size}"),
                false,
            ),
            (
                "a size that is not plain decimal",
                format!("demo/mod.py,sha256={digest},0{size}"),
                false,
            ),
            ("four fields", format!("{own},extra"), false),
            ("two fields", format!("demo/mod.py,sha256={digest}"), false),
            (
                "two padding characters",
                format!("demo/mod.py,sha256={digest}==,{size}"),
                true,
            ),
            ("no row", "demo/other.py,,".to_string(), false),
        ];
        for (case, rows, wrong_after_rollback) in cases {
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
                message.starts_with("PyPI: `pip install --force-reinstall` or")
                    && message.contains("were left as they are"),
                "{case}: {message}"
            );
            assert_eq!(site.record(), record, "{case}");

            // The rollback has nothing of its own to put back.
            let payload = site.roll_back(&[("demo/mod.py", Some(ORIGINAL))]).await;
            match (&payload, wrong_after_rollback) {
                (None, false) => {}
                (Some(payload), true) => {
                    assert!(payload.files.is_empty(), "{case}");
                    assert!(
                        stale(payload).contains("rows of restored files do not describe them"),
                        "{case}: {}",
                        stale(payload)
                    );
                }
                _ => panic!("{case}: {payload:?}"),
            }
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
        let payload = fixup(PURL, &root, &keys(&["demo/mod.py"])).await.unwrap();
        assert!(payload.files.is_empty());
        assert!(stale(&payload).contains("has no .dist-info/RECORD"));
        assert_eq!(
            std::fs::read_to_string(egg.join("installed-files.txt")).unwrap(),
            "../demo/mod.py\n"
        );

        // No metadata at all.
        let bare = tempfile::tempdir().unwrap();
        let payload = fixup(PURL, bare.path(), &keys(&["demo/mod.py"]))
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
        let pre = snapshot(PURL, &root, &files, &[]).await.unwrap();
        std::fs::write(root.join("demo/mod.py"), PATCHED).unwrap();
        let payload = sync(PURL, &root, &files, &pre, None, Run::Applied)
            .await
            .0
            .unwrap();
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
    /// installed into the same prefix is a PyPI install and is rewritten,
    /// with the note that a reinstall there reverts the patch.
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
                let note = payload.advisory.expect("the reinstall note");
                assert_eq!(note.code, SidecarAdvisoryCode::PypiReinstallReverts);
                assert_eq!(note.severity, SidecarSeverity::Info);
                assert_eq!(site.verify_hashed_rows(), 1);
                let payload = site
                    .roll_back(&[("demo/mod.py", Some(ORIGINAL))])
                    .await
                    .unwrap();
                assert!(payload.advisory.is_none(), "a rollback needs no note");
                assert_eq!(site.record(), record);
            }
        }
    }

    /// What a clean rewrite says about reinstalls, word for word: nothing
    /// in a virtualenv; in a pixi or conda prefix, what the advisory said
    /// there before `RECORD` was rewritten, without the part about the
    /// records. It is an `info` note under its own code, not the
    /// `pypi_record_stale` warning: nothing is stale.
    #[tokio::test]
    async fn a_clean_rewrite_keeps_the_reinstall_note_of_a_pixi_or_conda_prefix() {
        let in_prefix = |marker: Option<&str>| {
            let tmp = tempfile::tempdir().unwrap();
            let root = match marker {
                None => tmp.path().join(".venv/lib/python3.13/site-packages"),
                Some(marker) => {
                    let prefix = tmp.path().join("env");
                    std::fs::create_dir_all(prefix.join("conda-meta")).unwrap();
                    if marker == "pixi" {
                        std::fs::write(prefix.join("conda-meta").join("pixi"), "{}").unwrap();
                    }
                    prefix.join("lib").join("python3.13").join("site-packages")
                }
            };
            let site = Site::at(tmp, root);
            // A wheel uv installed for pixi, or pip into a conda env.
            site.put(&format!("{DIST_INFO}/INSTALLER"), b"uv-pixi\n");
            site.put("demo/mod.py", ORIGINAL);
            site.set_record(&format!("{}\n", row("demo/mod.py", ORIGINAL)));
            site
        };
        let cases = [
            (None, None),
            (
                Some("pixi"),
                Some(
                    "PyPI: pixi installed these packages. `pixi reinstall`, or an environment \
                     pixi rebuilds, will revert these patches; run `socket-patch apply` after it.",
                ),
            ),
            (
                Some("conda"),
                Some(
                    "PyPI: these packages are in a conda environment. Reinstalling one (`conda \
                     install --force-reinstall`, or `pip install --force-reinstall` for a \
                     package pip installed there), or recreating the environment, will revert \
                     these patches.",
                ),
            ),
        ];
        for (marker, note) in cases {
            let site = in_prefix(marker);
            let payload = site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
            assert_eq!(
                rewritten(&payload),
                [(RECORD_REL, SidecarFileAction::Rewritten)],
                "{marker:?}"
            );
            assert_eq!(
                payload.advisory.as_ref().map(|a| a.message.as_str()),
                note,
                "{marker:?}"
            );
            if let Some(advisory) = &payload.advisory {
                assert_eq!(advisory.code, SidecarAdvisoryCode::PypiReinstallReverts);
                assert_eq!(advisory.severity, SidecarSeverity::Info);
            }

            // A row left as it was is the warning, which says the same
            // about reinstalls: one advisory, not two.
            let site = in_prefix(marker);
            site.set_record(&format!("{}\n", row("demo/mod.py", b"other bytes\n")));
            let payload = site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
            assert_eq!(
                payload.advisory.as_ref().map(|a| a.code),
                Some(SidecarAdvisoryCode::PypiRecordStale),
                "{marker:?}"
            );
        }
    }

    /// What an interrupted `RECORD` write left in the `.dist-info` (a
    /// stage that was never renamed, an original that was never dropped)
    /// is removed by the next run that looks at the `RECORD`, however soon
    /// it comes: the run that finishes a killed one follows it by seconds,
    /// and a rollback may be the last run to look. An uninstall removes
    /// what `RECORD` lists: such a file would keep the `.dist-info`, and
    /// with it the distribution, listed as installed.
    #[tokio::test]
    async fn leftovers_of_an_interrupted_record_write_are_removed_by_the_next_run() {
        let listed = |site: &Site| {
            let mut names: Vec<String> = std::fs::read_dir(site.path(DIST_INFO))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let uuid = uuid::Uuid::new_v4();
        // Not leftovers of a `RECORD` rewrite. First the stage and the
        // set-aside copy of a `RECORD` that is a file of a patch: another
        // run, of a patch that replaces `RECORD` itself, may be about to
        // rename that stage, and its package fails without it. Then the
        // only copy of what a failed undo could not put back, another
        // file's stage, and names that are not stages.
        let others = [
            format!(".socket-stage-RECORD-{uuid}"),
            format!(".socket-orig-RECORD-{uuid}"),
            format!(".socket-kept-RECORD-{uuid}"),
            format!(".socket-optional-stage-METADATA-{uuid}"),
            ".socket-optional-stage-RECORD-notes".to_string(),
            format!(".socket-optional-stage-RECORD.bak-{uuid}"),
        ];
        let stage = |site: &Site| {
            for name in [
                format!(".socket-optional-stage-RECORD-{uuid}"),
                format!(".socket-optional-orig-RECORD-{uuid}"),
            ]
            .iter()
            .chain(&others)
            {
                site.put(&format!("{DIST_INFO}/{name}"), b"left by a killed run\n");
            }
        };
        let mut expected: Vec<String> = others.to_vec();
        expected.extend(["METADATA".to_string(), "RECORD".to_string()]);
        expected.sort();

        // A run that writes files (the engine's own write).
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        site.set_record(&format!("{}\n", row("demo/mod.py", ORIGINAL)));
        stage(&site);
        let patch = Patch::new(&site, &[("demo/mod.py", Some(ORIGINAL), PATCHED)]);
        patch.apply(&site).await;
        assert_eq!(listed(&site), expected);
        assert_eq!(site.record(), format!("{}\n", row("demo/mod.py", PATCHED)));

        // A run that finds nothing to write, and a rollback.
        stage(&site);
        patch.apply(&site).await;
        assert_eq!(listed(&site), expected);
        stage(&site);
        patch.roll_back(&site).await;
        assert_eq!(listed(&site), expected);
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
        let payload = fixup(PURL, &site.root, &keys(&["demo/mod.py", "demo/added.py"]))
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
        let pre = snapshot(PURL, &site.root, &files, &[]).await.unwrap();
        assert_eq!(
            pre.was.keys().collect::<Vec<_>>(),
            ["demo/mod.py"],
            "the escaping key is never read"
        );
        site.put("demo/mod.py", PATCHED);
        let payload = sync(PURL, &site.root, &files, &pre, None, Run::Applied)
            .await
            .0
            .unwrap();
        assert!(payload.advisory.is_none());
        assert_eq!(site.record(), format!("{}\n", row("demo/mod.py", PATCHED)));
    }

    #[test]
    fn a_record_path_is_recognised_however_it_is_spelled() {
        let rel = "demo-1.0.dist-info/RECORD";
        for path in [
            "demo-1.0.dist-info/RECORD",
            "Demo-1.0.DIST-INFO/record",
            "./demo-1.0.dist-info/RECORD",
            "demo-1.0.dist-info//RECORD",
            "demo-1.0.dist-info/./RECORD",
            "demo-1.0.dist-info\\RECORD",
        ] {
            assert!(same_record_path(path, rel), "{path}");
        }
        for path in [
            "demo-1.0.dist-info/METADATA",
            "demo-1.0.dist-info/RECORD.jws",
            "other-1.0.dist-info/RECORD",
            "RECORD",
            "demo/RECORD",
        ] {
            assert!(!same_record_path(path, rel), "{path}");
        }
    }

    #[tokio::test]
    async fn snapshot_reads_pypi_packages_only() {
        let site = Site::new();
        site.put("demo/mod.py", ORIGINAL);
        let files = keys(&["demo/mod.py", "demo/added.py"]);
        assert!(snapshot("pkg:npm/demo@1.0.0", &site.root, &files, &[])
            .await
            .is_none());
        let pre = snapshot(PURL, &site.root, &files, &[]).await.unwrap();
        assert_eq!(pre.was["demo/mod.py"], State::File(Content::of(ORIGINAL)));
        assert_eq!(pre.was["demo/added.py"], State::Absent);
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
                    mode: None,
                },
            ),
            (
                "package/demo/_added.py".to_string(),
                PatchFileInfo {
                    before_hash: String::new(),
                    after_hash: git_hash(added),
                    mode: None,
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
                    mode: None,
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

    // ── a run that was interrupted, and the run after it ─────────────

    const OTHER_ORIGINAL: &[u8] = b"def g():\n    return 'original too'\n";
    const OTHER_PATCHED: &[u8] = b"def g():\n    return 'patched too'\n";
    const ADDED: &[u8] = b"# a module the patch adds\n";

    /// One file of a patch: its key, its bytes before (`None` for a file
    /// the patch adds) and after.
    type PatchedFile<'a> = (&'a str, Option<&'a [u8]>, &'a [u8]);

    /// A patch of `demo`, with every blob stored.
    struct Patch {
        files: HashMap<String, PatchFileInfo>,
        blobs: PathBuf,
    }

    impl Patch {
        fn new(site: &Site, entries: &[PatchedFile<'_>]) -> Self {
            let blobs = site.root.parent().unwrap().join("blobs");
            std::fs::create_dir_all(&blobs).unwrap();
            let mut files = HashMap::new();
            for (key, before, after) in entries {
                for bytes in before.iter().chain([after]) {
                    std::fs::write(blobs.join(git_hash(bytes)), bytes).unwrap();
                }
                files.insert(
                    key.to_string(),
                    PatchFileInfo {
                        before_hash: before.map(git_hash).unwrap_or_default(),
                        after_hash: git_hash(after),
                        mode: None,
                    },
                );
            }
            Self { files, blobs }
        }

        fn drop_blob(&self, bytes: &[u8]) {
            std::fs::remove_file(self.blobs.join(git_hash(bytes))).unwrap();
        }

        async fn apply(&self, site: &Site) -> crate::patch::apply::ApplyResult {
            let result = apply_package_patch(
                ReadScope::Workspace,
                PURL,
                &site.root,
                &self.files,
                &PatchSources::blobs_only(&self.blobs),
                false,
                MismatchPolicy::Strict,
            )
            .await;
            assert!(result.success, "{:?}", result.error);
            result
        }

        async fn roll_back(&self, site: &Site) -> crate::patch::rollback::RollbackResult {
            let result = rollback_package_patch(
                ReadScope::Workspace,
                PURL,
                &site.root,
                &self.files,
                &self.blobs,
                false,
            )
            .await;
            assert!(result.success, "{:?}", result.error);
            result
        }
    }

    /// `demo` with two modules and the `RECORD` pip wrote for them, and a
    /// patch that replaces both and adds a third.
    fn two_file_install() -> (Site, Patch, String) {
        let site = Site::new();
        site.put("demo/a.py", ORIGINAL);
        site.put("demo/b.py", OTHER_ORIGINAL);
        let original = format!(
            "{}\r\n{}\r\n{RECORD_REL},,\r\n",
            row("demo/a.py", ORIGINAL),
            row("demo/b.py", OTHER_ORIGINAL)
        );
        site.set_record(&original);
        let patch = Patch::new(
            &site,
            &[
                ("demo/_added.py", None, ADDED),
                ("demo/a.py", Some(ORIGINAL), PATCHED),
                ("demo/b.py", Some(OTHER_ORIGINAL), OTHER_PATCHED),
            ],
        );
        (site, patch, original)
    }

    fn patched_record() -> String {
        format!(
            "{}\r\n{}\r\n{RECORD_REL},,\r\n{}\r\n",
            row("demo/a.py", PATCHED),
            row("demo/b.py", OTHER_PATCHED),
            row("demo/_added.py", ADDED)
        )
    }

    fn sidecar_files(sidecar: &Option<crate::patch::sidecars::SidecarRecord>) -> Vec<&str> {
        sidecar
            .iter()
            .flat_map(|record| &record.files)
            .map(|file| file.path.as_str())
            .collect()
    }

    /// A patch that lists `RECORD` among its own files, through the engine
    /// that stages it: the patch's `RECORD` is a file of the package like
    /// any other, staged before the rows are planned, and nothing here may
    /// touch that stage. The apply writes it, the rows are not rewritten
    /// (the patch wrote the file it wants there, which the advisory says),
    /// a second apply has nothing to do, and the rollback puts the
    /// installer's file back.
    #[tokio::test]
    async fn the_engine_applies_and_rolls_back_a_patch_that_replaces_record_itself() {
        let dist_info_names = |site: &Site| {
            let mut names: Vec<String> = std::fs::read_dir(site.path(DIST_INFO))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let site = Site::new();
        site.put("demo/a.py", ORIGINAL);
        let installed = format!("{}\n{RECORD_REL},,\n", row("demo/a.py", ORIGINAL));
        site.set_record(&installed);
        let shipped = format!("{}\n{RECORD_REL},,\n", row("demo/a.py", PATCHED));
        let patch = Patch::new(
            &site,
            &[
                ("demo/a.py", Some(ORIGINAL), PATCHED),
                (RECORD_REL, Some(installed.as_bytes()), shipped.as_bytes()),
            ],
        );

        let result = patch.apply(&site).await;
        assert_eq!(result.files_patched, [RECORD_REL, "demo/a.py"]);
        assert_eq!(std::fs::read(site.path("demo/a.py")).unwrap(), PATCHED);
        assert_eq!(site.record(), shipped);
        let sidecar = result
            .sidecar
            .expect("the rows were not this module's to write");
        assert!(sidecar.files.is_empty(), "{:?}", sidecar.files);
        assert!(
            stale(&sidecar).contains("the patch replaces .dist-info/RECORD itself"),
            "{}",
            stale(&sidecar)
        );
        assert_eq!(dist_info_names(&site), ["METADATA", "RECORD"]);

        // Already patched: nothing to write, nothing to say.
        let result = patch.apply(&site).await;
        assert!(result.files_patched.is_empty());
        assert!(result.sidecar.is_none(), "{:?}", result.sidecar);
        assert_eq!(site.record(), shipped);

        let result = patch.roll_back(&site).await;
        assert_eq!(result.files_rolled_back, [RECORD_REL, "demo/a.py"]);
        assert!(result.sidecar.is_none(), "{:?}", result.sidecar);
        assert_eq!(std::fs::read(site.path("demo/a.py")).unwrap(), ORIGINAL);
        assert_eq!(site.record(), installed);
        assert_eq!(dist_info_names(&site), ["METADATA", "RECORD"]);

        // Already original.
        let result = patch.roll_back(&site).await;
        assert!(result.files_rolled_back.is_empty());
        assert!(result.sidecar.is_none(), "{:?}", result.sidecar);
        assert_eq!(site.record(), installed);
    }

    /// The rollback of such a patch on its own, from the state an apply
    /// leaves: the restore of `RECORD` is staged like any file's, and is
    /// not touched either.
    #[tokio::test]
    async fn the_engine_rolls_back_a_patch_that_replaces_record_itself() {
        let site = Site::new();
        let installed = format!("{}\n{RECORD_REL},,\n", row("demo/a.py", ORIGINAL));
        let shipped = format!("{}\n{RECORD_REL},,\n", row("demo/a.py", PATCHED));
        site.put("demo/a.py", PATCHED);
        site.set_record(&shipped);
        let patch = Patch::new(
            &site,
            &[
                ("demo/a.py", Some(ORIGINAL), PATCHED),
                (RECORD_REL, Some(installed.as_bytes()), shipped.as_bytes()),
            ],
        );

        let result = patch.roll_back(&site).await;
        assert_eq!(result.files_rolled_back, [RECORD_REL, "demo/a.py"]);
        assert!(result.sidecar.is_none(), "{:?}", result.sidecar);
        assert_eq!(std::fs::read(site.path("demo/a.py")).unwrap(), ORIGINAL);
        assert_eq!(site.record(), installed);
    }

    /// A patch key may spell the `.dist-info` otherwise than the directory
    /// is named. On a file system that folds case it is the same `RECORD`,
    /// so it is the patch's all the same: its stage is left alone, and no
    /// second `RECORD` is planned over the one the patch writes.
    #[tokio::test]
    async fn a_patch_that_names_record_in_another_case_still_owns_it() {
        let site = Site::new();
        site.put("demo/a.py", ORIGINAL);
        let installed = format!("{}\n{RECORD_REL},,\n", row("demo/a.py", ORIGINAL));
        site.set_record(&installed);
        if !crate::utils::fs::folds_case(&site.path(DIST_INFO)).await {
            eprintln!("skipping: this file system does not fold case");
            return;
        }
        // Not what a rewrite of the installer's rows would produce.
        let shipped = "# the RECORD the patch ships\n".to_string();
        let patch = Patch::new(
            &site,
            &[
                ("demo/a.py", Some(ORIGINAL), PATCHED),
                (
                    "Demo-1.0.DIST-INFO/RECORD",
                    Some(installed.as_bytes()),
                    shipped.as_bytes(),
                ),
            ],
        );

        let result = patch.apply(&site).await;
        assert_eq!(site.record(), shipped);
        let sidecar = result.sidecar.expect("the advisory");
        assert!(sidecar.files.is_empty(), "{:?}", sidecar.files);
        assert!(stale(&sidecar).contains("the patch replaces .dist-info/RECORD itself"));

        patch.roll_back(&site).await;
        assert_eq!(site.record(), installed);
    }

    /// A rollback killed between two of its renames leaves some files
    /// restored and the others patched, under rows that all describe the
    /// patched bytes. The run after it restores the rest, and puts back
    /// the rows of the files the first run restored as well: what they
    /// held is read from the stored blobs of the patch.
    #[tokio::test]
    async fn a_rollback_interrupted_between_files_is_finished_by_the_next_run() {
        let (site, patch, original) = two_file_install();
        patch.apply(&site).await;
        assert_eq!(site.record(), patched_record());

        // What the killed run got done: the added file and `a.py`.
        std::fs::remove_file(site.path("demo/_added.py")).unwrap();
        site.put("demo/a.py", ORIGINAL);

        let result = patch.roll_back(&site).await;
        assert_eq!(result.files_rolled_back, ["demo/b.py"]);
        assert_eq!(sidecar_files(&result.sidecar), [RECORD_REL]);
        assert!(result.sidecar.unwrap().advisory.is_none());
        assert_eq!(site.record(), original);
    }

    /// The same rerun without the blob that says what a restored file held:
    /// its row cannot be shown to be the patch's, stays as it is, and the
    /// rollback says that `RECORD` does not describe the file.
    #[tokio::test]
    async fn a_rollback_rerun_that_cannot_repair_a_row_says_so() {
        let (site, patch, _) = two_file_install();
        patch.apply(&site).await;
        site.put("demo/a.py", ORIGINAL);
        patch.drop_blob(PATCHED);

        let result = patch.roll_back(&site).await;
        let sidecar = result.sidecar.expect("the rows put back, and the one left");
        assert_eq!(sidecar.files.len(), 1);
        let advisory = sidecar.advisory.expect("a row still describes other bytes");
        assert_eq!(advisory.code, SidecarAdvisoryCode::PypiRecordStale);
        assert_eq!(advisory.severity, SidecarSeverity::Warning);
        assert!(
            advisory.message.contains("do not describe"),
            "{}",
            advisory.message
        );
        assert_eq!(
            site.record(),
            format!(
                "{}\r\n{}\r\n{RECORD_REL},,\r\n",
                row("demo/a.py", PATCHED),
                row("demo/b.py", OTHER_ORIGINAL)
            ),
            "b.py and the added file are put back; a.py's row is left"
        );
    }

    /// A rollback killed after its last rename, before `RECORD` was
    /// written: every file is original under rows of the patched bytes.
    /// The run after it writes no file, and still puts the rows back.
    #[tokio::test]
    async fn a_rollback_interrupted_before_record_is_finished_by_the_next_run() {
        let (site, patch, original) = two_file_install();
        patch.apply(&site).await;
        std::fs::remove_file(site.path("demo/_added.py")).unwrap();
        site.put("demo/a.py", ORIGINAL);
        site.put("demo/b.py", OTHER_ORIGINAL);

        let result = patch.roll_back(&site).await;
        assert!(result.files_rolled_back.is_empty());
        assert_eq!(sidecar_files(&result.sidecar), [RECORD_REL]);
        assert_eq!(site.record(), original);

        // Nothing left to do.
        let result = patch.roll_back(&site).await;
        assert!(result.sidecar.is_none(), "{:?}", result.sidecar);
        assert_eq!(site.record(), original);
    }

    /// An apply killed between two of its renames: the added file is
    /// there, with no row, and one module is patched under its old row.
    /// The run after it patches the rest, lists the added file (the patch
    /// record says it is new) and rewrites the old row (it describes the
    /// stored before-blob).
    #[tokio::test]
    async fn an_apply_interrupted_between_files_is_finished_by_the_next_run() {
        let (site, patch, _) = two_file_install();
        site.put("demo/_added.py", ADDED);
        site.put("demo/a.py", PATCHED);

        let result = patch.apply(&site).await;
        assert_eq!(result.files_patched, ["demo/b.py"]);
        assert_eq!(sidecar_files(&result.sidecar), [RECORD_REL]);
        assert!(result.sidecar.unwrap().advisory.is_none());
        assert_eq!(site.record(), patched_record());
        assert_eq!(site.verify_hashed_rows(), 3);
    }

    /// An apply killed after its last rename: every file is patched and
    /// `RECORD` is the installer's. The run after it writes no file, and
    /// still brings `RECORD` in line.
    #[tokio::test]
    async fn an_apply_interrupted_before_record_is_finished_by_the_next_run() {
        let (site, patch, _) = two_file_install();
        site.put("demo/_added.py", ADDED);
        site.put("demo/a.py", PATCHED);
        site.put("demo/b.py", OTHER_PATCHED);

        let result = patch.apply(&site).await;
        assert!(result.files_patched.is_empty());
        assert_eq!(sidecar_files(&result.sidecar), [RECORD_REL]);
        assert!(result.sidecar.unwrap().advisory.is_none());
        assert_eq!(site.record(), patched_record());

        let result = patch.apply(&site).await;
        assert!(result.sidecar.is_none(), "{:?}", result.sidecar);
    }

    /// The same rerun on a machine that holds only the patched blobs (an
    /// apply downloads no before-blob): the added file is listed, which
    /// needs none, and the rows of the replaced files stay, with an
    /// advisory that names the remedy instead of blaming someone else's
    /// row. It is repeated by every run until the rows are in line.
    #[tokio::test]
    async fn an_apply_rerun_without_the_before_blobs_lists_added_files_and_says_so() {
        let (site, patch, _) = two_file_install();
        site.put("demo/_added.py", ADDED);
        site.put("demo/a.py", PATCHED);
        patch.drop_blob(ORIGINAL);

        for run in 0..2 {
            let result = patch.apply(&site).await;
            let sidecar = result
                .sidecar
                .unwrap_or_else(|| panic!("run {run}: no record"));
            let advisory = sidecar.advisory.expect("a.py's row is still the old one");
            assert_eq!(advisory.code, SidecarAdvisoryCode::PypiRecordStale);
            assert!(
                advisory.message.contains("an earlier run")
                    && advisory.message.contains("socket-patch rollback"),
                "run {run}: {}",
                advisory.message
            );
            assert_eq!(
                site.record(),
                format!(
                    "{}\r\n{}\r\n{RECORD_REL},,\r\n{}\r\n",
                    row("demo/a.py", ORIGINAL),
                    row("demo/b.py", OTHER_PATCHED),
                    row("demo/_added.py", ADDED)
                ),
                "run {run}"
            );
        }

        // The remedy the advisory names: the rollback fetches the
        // before-blobs (here: they are put back), and the apply after it
        // rewrites every row.
        std::fs::write(patch.blobs.join(git_hash(ORIGINAL)), ORIGINAL).unwrap();
        patch.roll_back(&site).await;
        let result = patch.apply(&site).await;
        assert!(result.sidecar.unwrap().advisory.is_none());
        assert_eq!(site.record(), patched_record());
    }

    /// A file the patch adds that is already there with the patched bytes
    /// and no row, before any run of the patch (another distribution ships
    /// it too, say), is taken for the patch's own: the apply lists it like
    /// a file it created, and the rollback deletes it and takes its row
    /// out, as it deletes every patch-added file that holds the patched
    /// bytes.
    #[tokio::test]
    async fn an_added_file_already_there_with_the_patched_bytes_is_the_patchs() {
        let (site, patch, original) = two_file_install();
        site.put("demo/_added.py", ADDED);

        let result = patch.apply(&site).await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(site.record(), patched_record());
        assert!(result.sidecar.unwrap().advisory.is_none());

        let result = patch.roll_back(&site).await;
        assert!(result.success, "{:?}", result.error);
        assert!(!site.path("demo/_added.py").exists());
        assert_eq!(site.record(), original);
    }

    /// A distribution with both a `.dist-info` and a leftover `.egg-info`
    /// of the same release has a `RECORD`: the `.dist-info` is the one
    /// looked in, whichever the directory lists first.
    #[tokio::test]
    async fn a_dist_info_is_preferred_over_an_egg_info_of_the_same_release() {
        let site = Site::new();
        // Several names, so that one of them is listed before the
        // `.dist-info` on any filesystem.
        for name in [
            "demo-1.0-py3.8.egg-info",
            "demo-1.0-py3.9.egg-info",
            "demo-1.0-py3.10.egg-info",
            "demo-1.0-py3.11.egg-info",
            "demo-1.0-py3.12.egg-info",
            "demo-1.0-py3.13.egg-info",
            "demo-1.0.egg-info",
            "Demo-1.0-py3.7.egg-info",
        ] {
            site.put(
                &format!("{name}/PKG-INFO"),
                b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n",
            );
        }
        site.put("demo/a.py", ORIGINAL);
        site.set_record(&format!("{}\n", row("demo/a.py", ORIGINAL)));
        let patch = Patch::new(&site, &[("demo/a.py", Some(ORIGINAL), PATCHED)]);

        let result = patch.apply(&site).await;
        assert_eq!(sidecar_files(&result.sidecar), [RECORD_REL]);
        assert!(result.sidecar.unwrap().advisory.is_none());
        assert_eq!(site.record(), format!("{}\n", row("demo/a.py", PATCHED)));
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

        let check = |when: &str| {
            assert_eq!(
                std::fs::metadata(&record).unwrap().permissions().mode() & 0o777,
                0o640,
                "{when}"
            );
            let mut names: Vec<String> = std::fs::read_dir(site.path(DIST_INFO))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            assert_eq!(names, ["METADATA", "RECORD"], "{when}");
        };
        // Written on its own (a run that writes no other file).
        site.apply(&[("demo/mod.py", PATCHED)]).await.unwrap();
        check("its own write");
        site.roll_back(&[("demo/mod.py", Some(ORIGINAL))])
            .await
            .unwrap();
        // Staged in the package's write, through the engine.
        let patch = Patch::new(&site, &[("demo/mod.py", Some(ORIGINAL), PATCHED)]);
        assert_eq!(
            sidecar_files(&patch.apply(&site).await.sidecar),
            [RECORD_REL]
        );
        check("the package's write");
        assert_eq!(
            sidecar_files(&patch.roll_back(&site).await.sidecar),
            [RECORD_REL]
        );
        check("the rollback's write");
    }
}
