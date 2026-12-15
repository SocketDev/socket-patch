//! Bounded archive readers, integrity verification and registry metadata transport.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::api::client::network_error_detail;
use crate::api::retry::ApiTimeouts;
use crate::constants::USER_AGENT;
use crate::patch::apply::is_safe_relative_subpath;
use crate::utils::zip_entry;

use super::lock_inventory::LockIntegrity;

/// The default npm registry; override with `SOCKET_NPM_REGISTRY` (the
/// enterprise-mirror / test escape hatch — `.npmrc` parsing is out of
/// scope, but lock-recorded `resolved` URLs already carry custom hosts).
pub const DEFAULT_NPM_REGISTRY: &str = "https://registry.npmjs.org";

/// Whole-package caps for the fetches and the extractors here, which unpack
/// to disk — bounded so a poisoned lockfile cannot turn the fetch into a
/// disk/memory bomb. They are the one set every path that handles a package
/// holds it to (`patch::archive_limits`): a download is held in memory, and
/// an extractor holds one 64 KiB buffer beside it, so the unpacked bytes
/// bound the disk an extraction may fill. There is no separate limit on one
/// entry: `@next/swc-linux-x64-gnu` holds one of 135.7 MiB and
/// `tensorflow_cpu` one of 603.3 MiB.
pub(crate) const MAX_DOWNLOAD_BYTES: u64 = crate::patch::archive_limits::MAX_DOWNLOAD_BYTES;
// `pub(crate)`: `common::read_zip_members` is the in-memory twin of
// [`extract_zip`] and must refuse exactly the same archives, so it reads the
// one set of caps rather than carrying a copy that can drift.
pub(crate) const MAX_TOTAL_DECOMPRESSED_BYTES: u64 =
    crate::patch::archive_limits::MAX_INFLATED_BYTES;
pub(crate) const MAX_ENTRY_BYTES: u64 = MAX_TOTAL_DECOMPRESSED_BYTES;
pub(crate) const MAX_ENTRIES: usize = crate::patch::archive_limits::MAX_ENTRIES;

/// The caps of the extractors here as one value, so that a test can run
/// them against caps it can reach: at the real ones a fixture one byte past
/// a cap is a gigabyte of content.
#[derive(Clone, Copy)]
struct ExtractCaps {
    entries: usize,
    entry_bytes: u64,
    total_bytes: u64,
}

const EXTRACT_CAPS: ExtractCaps = ExtractCaps {
    entries: MAX_ENTRIES,
    entry_bytes: MAX_ENTRY_BYTES,
    total_bytes: MAX_TOTAL_DECOMPRESSED_BYTES,
};

#[cfg(test)]
thread_local! {
    /// The caps a test set for its own thread, where it set any.
    static TEST_EXTRACT_CAPS: std::cell::Cell<Option<ExtractCaps>> =
        const { std::cell::Cell::new(None) };
}

/// The caps an extraction is held to: [`EXTRACT_CAPS`], or under test the
/// ones the test set for its thread.
fn extract_caps() -> ExtractCaps {
    #[cfg(test)]
    if let Some(caps) = TEST_EXTRACT_CAPS.with(std::cell::Cell::get) {
        return caps;
    }
    EXTRACT_CAPS
}

#[derive(Debug)]
pub enum FetchError {
    /// The entry cannot be verified against the lockfile (no integrity
    /// recorded, or no fetcher for its ecosystem) — decided BEFORE any
    /// network I/O; the caller keeps its `package_not_installed` outcome.
    Unverifiable(String),
    /// The fetch was attempted and failed (HTTP error, size cap, integrity
    /// mismatch, extraction failure). User-facing message.
    Failed(String),
}

/// Shared registry HTTP client for metadata and verified artifact downloads.
pub type RegistryClient = reqwest::Client;

pub fn build_registry_client() -> RegistryClient {
    registry_client_builder(USER_AGENT)
        .build()
        .expect("failed to build registry HTTP client")
}

/// The one builder behind every registry client (npm-family, PyPI, Go,
/// NuGet, Maven), sending `user_agent`. It applies the shared
/// [`ApiTimeouts`] transport policy: a connect bound plus an idle read
/// bound that restarts on every chunk, and no total deadline, so a large
/// artifact that keeps streaming is never cut off while a stalled host
/// still fails the fetch.
pub(crate) fn registry_client_builder(user_agent: &str) -> reqwest::ClientBuilder {
    registry_timeouts().apply(crate::utils::http::client_builder().user_agent(user_agent))
}

fn registry_timeouts() -> ApiTimeouts {
    #[cfg(test)]
    if let Some(t) = test_timeouts::get() {
        return t;
    }
    ApiTimeouts::default()
}

/// Test-only override of [`registry_timeouts`] for the current thread, so a
/// test can prove the idle bound and the absence of a total deadline in
/// seconds rather than minutes. `#[tokio::test]` runs on one thread.
#[cfg(test)]
pub(crate) mod test_timeouts {
    use std::cell::Cell;

    use crate::api::retry::ApiTimeouts;

    thread_local! {
        static OVERRIDE: Cell<Option<ApiTimeouts>> = const { Cell::new(None) };
    }

    pub(crate) fn get() -> Option<ApiTimeouts> {
        OVERRIDE.with(Cell::get)
    }

    /// Shortens the bounds until the returned guard drops.
    pub(crate) fn set(t: ApiTimeouts) -> Guard {
        OVERRIDE.with(|c| c.set(Some(t)));
        Guard
    }

    pub(crate) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            OVERRIDE.with(|c| c.set(None));
        }
    }
}

/// The npm registry base after the env override.
pub fn npm_registry_base() -> String {
    std::env::var("SOCKET_NPM_REGISTRY")
        .ok()
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_NPM_REGISTRY.to_string())
}

/// Conventional npm tarball URL: the scope stays in the package path, the
/// tarball leaf uses the bare name —
/// `{base}/@scope/name/-/name-1.0.0.tgz` / `{base}/name/-/name-1.0.0.tgz`.
pub fn npm_tarball_url(base: &str, name: &str, version: &str) -> String {
    let leaf = name.rsplit('/').next().unwrap_or(name);
    format!("{base}/{name}/-/{leaf}-{version}.tgz")
}

/// Whether `url` is the tarball URL a package manager derives on its own
/// for `name@version` under the registry `base` — and so leaves out of its
/// lock. pnpm drops `tarball:` and yarn berry drops the
/// `::__archiveUrl=` binding only for such a URL (pnpm's
/// `toLockfileResolution`, yarn's `isConventionalTarballUrl`); every other
/// `dist.tarball` is recorded. Both spell a scope as `@scope/name` or
/// `@scope%2fname`, and pnpm ignores the scheme. Yarn treats
/// registry.npmjs.org and registry.yarnpkg.com as one registry.
pub fn npm_tarball_is_conventional(base: &str, name: &str, version: &str, url: &str) -> bool {
    fn canonical(url: &str) -> String {
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .unwrap_or(url);
        let rest = match rest.strip_prefix("registry.yarnpkg.com") {
            Some(tail) if tail.is_empty() || tail.starts_with('/') => {
                format!("registry.npmjs.org{tail}")
            }
            _ => rest.to_string(),
        };
        rest.replace("%2f", "/").replace("%2F", "/")
    }
    canonical(url) == canonical(&npm_tarball_url(base.trim_end_matches('/'), name, version))
}

/// Run one of the extractors on the blocking pool.
///
/// A service archive is written out in full — tens of thousands of small
/// files for a big package — and doing that inline pinned a runtime worker
/// for the whole write, next to the downloads A6 runs concurrently. The
/// bytes move into the task, so callers hand over the archive they have
/// finished verifying.
pub(crate) async fn extract_on_blocking_pool<F>(
    bytes: Vec<u8>,
    dest: &Path,
    extract: F,
) -> Result<(), String>
where
    F: FnOnce(&[u8], &Path) -> Result<(), String> + Send + 'static,
{
    let dest = dest.to_path_buf();
    match tokio::task::spawn_blocking(move || extract(&bytes, &dest)).await {
        Ok(outcome) => outcome,
        Err(e) => Err(format!("extraction task failed: {e}")),
    }
}

/// The destination side of an archive walk: opens each entry's file and
/// creates each parent directory ONCE per walk (archives list a directory's
/// files consecutively, so the per-entry `create_dir_all` re-walked the same
/// parents for every member).
struct EntrySink<'a> {
    dest: &'a Path,
    /// Entries whose final path component is this are not written — the
    /// `fresh_copy` skip the vendor stage asks for (cargo's
    /// `.cargo-checksum.json`, which must never reach a path-dep copy).
    skip_file_name: Option<&'a str>,
    made: std::collections::HashSet<PathBuf>,
}

impl<'a> EntrySink<'a> {
    fn new(dest: &'a Path) -> Self {
        Self {
            dest,
            skip_file_name: None,
            made: std::collections::HashSet::new(),
        }
    }

    fn skipping(mut self, skip_file_name: Option<&'a str>) -> Self {
        self.skip_file_name = skip_file_name;
        self
    }

    /// Whether `rel` is one of the entries the caller asked to drop.
    fn skipped(&self, rel: &Path) -> bool {
        self.skip_file_name
            .is_some_and(|skip| rel.file_name().is_some_and(|n| n == skip))
    }

    /// Create `target`'s parent directory, once per walk.
    fn ensure_parent(&mut self, target: &Path) -> Result<(), String> {
        let Some(parent) = target.parent() else {
            return Ok(());
        };
        if !self.made.contains(parent) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            self.made.insert(parent.to_path_buf());
        }
        Ok(())
    }

    /// The open destination file for `rel`, or `None` when the entry is not
    /// written. The tar walk stays one pass: a tar entry is only reachable
    /// by reading the one before it.
    fn open(&mut self, rel: &Path) -> Result<Option<std::fs::File>, String> {
        let target = self.dest.join(rel);
        // The parent is created even for a skipped entry: what this stands
        // in for extracted the WHOLE archive and copied the tree out again,
        // and that copy walked directories, so a directory whose only member
        // was skipped still reached the stage.
        self.ensure_parent(&target)?;
        if self.skipped(rel) {
            return Ok(None);
        }
        std::fs::File::create(&target)
            .map(Some)
            .map_err(|e| format!("cannot create {}: {e}", target.display()))
    }
}

/// The destination `dest.join(rel)` names, with any `./` collapsed the way
/// the join collapses it — the key a repeated name and an aliasing spelling
/// are both recognised by. `Path::components` keeps a LEADING `CurDir`
/// ([`is_safe_relative_subpath`] allows one), so `./a` and `a` are two
/// `PathBuf`s for one file.
fn dest_rel(rel: &Path) -> PathBuf {
    if rel
        .components()
        .any(|c| matches!(c, std::path::Component::CurDir))
    {
        rel.components()
            .filter(|c| !matches!(c, std::path::Component::CurDir))
            .collect()
    } else {
        rel.to_path_buf()
    }
}

/// A destination under the ASCII case fold a case-insensitive filesystem
/// (APFS, NTFS) applies before it decides two names are one file.
fn fold_key(p: &Path) -> String {
    p.to_string_lossy().to_ascii_lowercase()
}

/// Aliasing paths and file/directory conflicts require sequential writes.
/// Non-ASCII names also use that path because volume normalization varies.
fn destinations_need_order(rels: &[PathBuf]) -> bool {
    let mut in_order = false;
    let mut files: std::collections::HashMap<String, &Path> = std::collections::HashMap::new();
    let mut dirs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut walked: Option<&Path> = None;
    for rel in rels {
        in_order |= !rel.as_os_str().as_encoded_bytes().is_ascii();
        // An archive lists a directory's files consecutively, so the parent
        // chain is nearly always the one the entry before it walked.
        let parent = rel.parent();
        if parent != walked {
            walked = parent;
            for ancestor in rel.ancestors().skip(1) {
                if ancestor.as_os_str().is_empty() {
                    break;
                }
                dirs.insert(fold_key(ancestor));
            }
        }
        match files.insert(fold_key(rel), rel.as_path()) {
            // Two spellings of one file the exact-path rule cannot see.
            Some(earlier) if earlier != rel.as_path() => in_order = true,
            _ => {}
        }
    }
    in_order || files.keys().any(|key| dirs.contains(key))
}

/// Copy an entry into its file, or discard its bytes when skipped or superseded.
fn drain_entry<R: std::io::Read>(
    reader: &mut R,
    out: Option<&mut std::fs::File>,
) -> std::io::Result<u64> {
    match out {
        Some(file) => std::io::copy(reader, file),
        None => std::io::copy(reader, &mut std::io::sink()),
    }
}

/// Give an extracted entry the exec-aware mode through its OWN open handle
/// (`fchmod`), so the walk never re-resolves the path it just wrote. The
/// chmod stays explicit: the mode must be exact regardless of umask.
#[cfg_attr(not(unix), allow(unused_variables))]
fn set_entry_mode(file: Option<&std::fs::File>, exec: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(file) = file {
            let perms = if exec { 0o755 } else { 0o644 };
            let _ = file.set_permissions(std::fs::Permissions::from_mode(perms));
        }
    }
}

/// Traversal-guarded zip extraction. `strip_first` mirrors the tar
/// behavior (composer dist zips carry a variable top dir; wheels carry
/// content at the root).
///
/// `pub(crate)` so the composer service-download path can extract a downloaded
/// dist zip into the vendor copy dir (`strip_first` = drop the top-level dir).
pub(crate) fn extract_zip(bytes: &[u8], dest: &Path, strip_first: bool) -> Result<(), String> {
    extract_zip_skipping(bytes, dest, strip_first, None)
}

/// [`extract_zip`], dropping any entry whose final path component is
/// `skip_file_name` (the `fresh_copy` skip a vendor stage asks for).
pub(crate) fn extract_zip_skipping(
    bytes: &[u8],
    dest: &Path,
    strip_first: bool,
    skip_file_name: Option<&str>,
) -> Result<(), String> {
    // Plan headers in archive order, then inflate independent entries in parallel.
    // The earliest refusal wins; a header refusal takes precedence at the same entry.
    let plan = plan_zip(bytes, dest, strip_first, skip_file_name)?;
    let body_refusal =
        inflate_planned_entries(bytes, &plan.entries, plan.declared_total, plan.in_order);
    match (body_refusal, plan.header_refusal) {
        // Both passes refused: the walk stopped at whichever entry came
        // first, and within one entry the header checks ran first.
        (Some((body_at, body)), Some((header_at, header))) => {
            Err(if body_at < header_at { body } else { header })
        }
        (Some((_, body)), None) => Err(body),
        (None, Some((_, header))) => Err(header),
        (None, None) => Ok(()),
    }
}

/// One entry pass one decided to read.
struct PlannedEntry {
    index: usize,
    /// The extraction-relative name, for the refusal messages.
    rel_str: String,
    declared: u64,
    exec: bool,
    /// Where the bytes go — `None` when the entry is read but not written:
    /// skipped by name, or an earlier spelling of a repeated name that a
    /// later entry overwrites.
    target: Option<PathBuf>,
    /// The directory to create before writing, when the plan left that to
    /// the inflate pass (see [`ZipPlan::in_order`]). `None` when the plan
    /// created every parent itself.
    parent: Option<PathBuf>,
}

struct ZipPlan {
    entries: Vec<PlannedEntry>,
    /// The first header-shaped refusal and the entry index it fired at.
    header_refusal: Option<(usize, String)>,
    /// What the planned entries declare they decompress to — the pool's
    /// work estimate.
    declared_total: u64,
    /// Aliasing entries must be written in order, creating each parent as needed.
    in_order: bool,
}

fn plan_zip(
    bytes: &[u8],
    dest: &Path,
    strip_first: bool,
    skip_file_name: Option<&str>,
) -> Result<ZipPlan, String> {
    let ExtractCaps {
        entries: max_entries,
        entry_bytes: max_entry_bytes,
        total_bytes: max_total_bytes,
    } = extract_caps();
    let mut archive = zip_entry::package_archive(std::io::Cursor::new(bytes))
        .map_err(|e| format!("unreadable zip: {e}"))?;
    if archive.len() > max_entries {
        return Err(format!("zip exceeds {max_entries} entries"));
    }
    let mut plan = ZipPlan {
        entries: Vec::new(),
        header_refusal: None,
        declared_total: 0,
        in_order: false,
    };
    // Each planned entry's destination relative to `dest`, which is what
    // the repeated-name rule and the aliasing check are decided on.
    let mut rels: Vec<PathBuf> = Vec::new();
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        // `by_index`, not the raw reader: an entry the decompressor refuses
        // (an unsupported method, an encrypted member) must be refused HERE,
        // at its index and with the sequential walk's words, rather than
        // falling through to a later check.
        let file = match archive.by_index(i) {
            Ok(file) => file,
            Err(e) => {
                plan.header_refusal = Some((i, format!("unreadable zip entry: {e}")));
                break;
            }
        };
        if file.is_dir() {
            continue;
        }
        let raw = PathBuf::from(zip_entry::name(&file));
        let rel = if strip_first {
            match strip_first_component(&raw) {
                Some(rel) => rel,
                None => continue,
            }
        } else {
            raw.clone()
        };
        let rel_str = rel.to_string_lossy().into_owned();
        if !is_safe_relative_subpath(&rel_str) {
            plan.header_refusal = Some((
                i,
                format!(
                    "zip entry `{}` escapes the extraction dir — refusing the artifact",
                    raw.display()
                ),
            ));
            break;
        }
        let declared = file.size();
        if declared > max_entry_bytes {
            plan.header_refusal = Some((
                i,
                format!("zip entry `{rel_str}` is {declared} bytes (cap {max_entry_bytes})"),
            ));
            break;
        }
        total += declared;
        if total > max_total_bytes {
            plan.header_refusal = Some((
                i,
                format!("zip decompresses past the {max_total_bytes}-byte cap"),
            ));
            break;
        }
        plan.declared_total += declared;
        rels.push(dest_rel(&rel));
        plan.entries.push(PlannedEntry {
            index: i,
            rel_str,
            declared,
            exec: zip_entry::is_executable(&file),
            target: Some(dest.join(&rel)),
            parent: None,
        });
    }
    plan.in_order = destinations_need_order(&rels);

    // The destination pass, in entry order.
    let mut out = EntrySink::new(dest).skipping(skip_file_name);
    if plan.in_order {
        // Aliasing destinations: leave the directories to the inflate pass,
        // which creates each one right before its own file, so a name used
        // as both a file and a directory fails from the same syscall at the
        // same entry as a sequential extraction.
        for entry in &mut plan.entries {
            entry.parent = entry
                .target
                .as_deref()
                .and_then(Path::parent)
                .map(Path::to_path_buf);
        }
    } else {
        for at in 0..plan.entries.len() {
            let Some(target) = plan.entries[at].target.clone() else {
                continue;
            };
            if let Err(detail) = out.ensure_parent(&target) {
                // Refuse at this entry: everything before it is written,
                // nothing after it.
                let index = plan.entries[at].index;
                plan.entries.truncate(at);
                plan.header_refusal = Some((index, detail));
                break;
            }
        }
    }
    // What is NOT written: an entry dropped by name, and every spelling of
    // a repeated destination but the last — which is what an in-order
    // extraction that overwrote it left behind.
    let mut written_at: std::collections::HashMap<&Path, usize> = std::collections::HashMap::new();
    for (at, rel) in rels.iter().enumerate().take(plan.entries.len()) {
        if out.skipped(rel) {
            plan.entries[at].target = None;
            continue;
        }
        if let Some(earlier) = written_at.insert(rel.as_path(), at) {
            plan.entries[earlier].target = None;
        }
    }
    Ok(plan)
}

/// Most entries one thread takes at a time, and the pool's ceiling. Small
/// files dominate a package archive, so handing them out in runs keeps the
/// cursor off the hot path without letting one thread hold a long tail.
const ZIP_CHUNK: usize = 16;
const ZIP_THREADS: usize = 8;

/// The pool only pays for itself on an archive with real inflating to do.
/// Measured on a 60-package composer vendor, where every dist zip is small:
/// spreading them cost 0.8 s of system time and 4x the involuntary context
/// switches for an instruction count that moved 3%, because each archive
/// was spawning and tearing down its own thread stacks. Below these, one
/// thread does the pass.
const ZIP_PARALLEL_MIN_ENTRIES: usize = 64;
const ZIP_PARALLEL_MIN_BYTES: u64 = 8 * 1024 * 1024;

/// Inflate the planned entries, writing each one that has a destination.
/// Returns the refusal at the LOWEST entry index, which is where the
/// one-at-a-time walk would have stopped.
fn inflate_planned_entries(
    bytes: &[u8],
    entries: &[PlannedEntry],
    declared_total: u64,
    in_order: bool,
) -> Option<(usize, String)> {
    let worth_spreading = !in_order
        && entries.len() >= ZIP_PARALLEL_MIN_ENTRIES
        && declared_total >= ZIP_PARALLEL_MIN_BYTES;
    let threads = if worth_spreading {
        (entries.len() / ZIP_CHUNK).clamp(1, ZIP_THREADS)
    } else {
        1
    };
    if threads == 1 {
        let mut archive = match zip::ZipArchive::new(std::io::Cursor::new(bytes)) {
            Ok(archive) => archive,
            // Pass one already opened it; an archive that fails here would
            // have failed there.
            Err(e) => return Some((0, format!("unreadable zip: {e}"))),
        };
        let mut refusal: Option<(usize, String)> = None;
        for entry in entries {
            if let Some(hit) = inflate_one(&mut archive, entry) {
                refusal.get_or_insert(hit);
                break;
            }
        }
        return refusal;
    }
    let cursor = std::sync::atomic::AtomicUsize::new(0);
    let refusal = std::sync::Mutex::new(None::<(usize, String)>);
    let refused = std::sync::atomic::AtomicBool::new(false);
    let worker = || {
        let mut archive = match zip::ZipArchive::new(std::io::Cursor::new(bytes)) {
            Ok(archive) => archive,
            Err(e) => {
                keep_lowest(&refusal, (0, format!("unreadable zip: {e}")));
                refused.store(true, std::sync::atomic::Ordering::Relaxed);
                return;
            }
        };
        loop {
            // The verdict is decided; a sequential walk would have stopped
            // writing by now, so stop taking work.
            if refused.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            let at = cursor.fetch_add(ZIP_CHUNK, std::sync::atomic::Ordering::Relaxed);
            if at >= entries.len() {
                return;
            }
            let upto = (at + ZIP_CHUNK).min(entries.len());
            for entry in &entries[at..upto] {
                if let Some(hit) = inflate_one(&mut archive, entry) {
                    keep_lowest(&refusal, hit);
                    refused.store(true, std::sync::atomic::Ordering::Relaxed);
                    break;
                }
            }
        }
    };
    std::thread::scope(|scope| {
        // `Scope::spawn` PANICS when the OS refuses a thread (EAGAIN under
        // RLIMIT_NPROC, ENOMEM), and this runs inline on a runtime worker
        // for the fetchers that validate in their async body. Take what the
        // OS gives and let the caller's own thread drain the rest — one
        // thread is a plain sequential walk.
        for _ in 1..threads {
            if std::thread::Builder::new()
                .spawn_scoped(scope, worker)
                .is_err()
            {
                break;
            }
        }
        worker();
    });
    refusal
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn keep_lowest(slot: &std::sync::Mutex<Option<(usize, String)>>, hit: (usize, String)) {
    let mut slot = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if slot.as_ref().is_none_or(|(at, _)| hit.0 < *at) {
        *slot = Some(hit);
    }
}

/// Read one planned entry, writing it when it has a destination.
fn inflate_one<R: std::io::Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    entry: &PlannedEntry,
) -> Option<(usize, String)> {
    use std::io::Read as _;
    let PlannedEntry {
        index,
        rel_str,
        declared,
        exec,
        target,
        parent,
    } = entry;
    // Only when the plan left the directories to this pass (aliasing
    // destinations); it creates them itself otherwise, once each.
    if let Some(parent) = parent {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return Some((*index, format!("cannot create {}: {e}", parent.display())));
        }
    }
    let mut out = match target {
        None => None,
        Some(path) => match std::fs::File::create(path) {
            Ok(file) => Some(file),
            Err(e) => {
                return Some((*index, format!("cannot create {}: {e}", path.display())));
            }
        },
    };
    let mut file = match archive.by_index(*index) {
        Ok(file) => file,
        Err(e) => return Some((*index, format!("unreadable zip entry: {e}"))),
    };
    // Keep an independent bound on decompression even when the zip reader
    // enforces the declared size. Read at most declared+1 and refuse on
    // any mismatch.
    let copied = match drain_entry(&mut (&mut file).take(declared + 1), out.as_mut()) {
        Ok(copied) => copied,
        Err(e) => return Some((*index, format!("cannot extract `{rel_str}`: {e}"))),
    };
    if copied != *declared {
        return Some((
            *index,
            format!(
                "zip entry `{rel_str}` decompresses to {copied} bytes but declares {declared} \
                 — refusing the artifact"
            ),
        ));
    }
    set_entry_mode(out.as_ref(), *exec);
    None
}

/// PyPI's JSON API base; override with `SOCKET_PYPI_JSON_API` (tests point it
/// at a mock). Used only to turn a lock's file hash into a download URL for
/// locks that record hashes without URLs (poetry.lock, which records one wheel
/// hash, and Pipfile.lock, which records every release file's hash).
pub const DEFAULT_PYPI_JSON_API: &str = "https://pypi.org/pypi";

pub(crate) fn pypi_json_api_base() -> String {
    std::env::var("SOCKET_PYPI_JSON_API")
        .ok()
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_PYPI_JSON_API.to_string())
}

/// go's default module proxy (the first element of go's default
/// `GOPROXY=https://proxy.golang.org,direct`).
pub const DEFAULT_GOPROXY: &str = "https://proxy.golang.org";

/// The module proxy go itself would ask for `module`, or `Err` when go would
/// not use a proxy for it: GOPROXY's first element is `off` or `direct`, or
/// the module matches GONOPROXY (defaulting to GOPRIVATE). Falling back to a
/// public proxy there would send a private module path off the machine.
/// A non-empty `SOCKET_GOPROXY` is an explicit choice and always wins.
///
/// GOPROXY / GONOPROXY / GOPRIVATE resolve as go resolves them: the
/// environment, then the `go env -w` file ([`crate::utils::go_env`]), so a
/// GOPRIVATE set with `go env -w` keeps a private path off the public
/// proxy and a mirror set that way is used (#344).
pub(crate) fn goproxy_base(module: &str) -> Result<String, String> {
    if let Ok(v) = std::env::var("SOCKET_GOPROXY") {
        let v = v.trim_end_matches('/').to_string();
        if !v.is_empty() {
            return Ok(v);
        }
    }
    let nonempty = |key: &str| crate::utils::go_env::go_env(key).filter(|v| !v.trim().is_empty());
    if let Some((key, patterns)) = nonempty("GONOPROXY")
        .map(|v| ("GONOPROXY", v))
        .or_else(|| nonempty("GOPRIVATE").map(|v| ("GOPRIVATE", v)))
    {
        if go_match_prefix_patterns(&patterns, module) {
            return Err(format!(
                "{module} matches {key}, so go fetches it directly, never through a \
                 module proxy; not fetching it (set SOCKET_GOPROXY to name a proxy \
                 that serves it)"
            ));
        }
    }
    let goproxy = nonempty("GOPROXY").unwrap_or_else(|| format!("{DEFAULT_GOPROXY},direct"));
    // A comma- OR pipe-separated list (go help goproxy); go tries the first
    // element first, and `off` / `direct` there mean no proxy is consulted.
    let first = goproxy
        .split([',', '|'])
        .map(|part| part.trim().trim_end_matches('/'))
        .find(|part| !part.is_empty())
        .unwrap_or(DEFAULT_GOPROXY);
    match first {
        "off" => Err("GOPROXY=off disables module downloads; not fetching".to_string()),
        "direct" => Err(
            "GOPROXY=direct fetches modules from their version control origin, which \
             socket-patch does not do; not fetching (set SOCKET_GOPROXY to name a proxy)"
                .to_string(),
        ),
        proxy => Ok(proxy.to_string()),
    }
}

/// `golang.org/x/mod/module.MatchPrefixPatterns`: does any comma-separated
/// glob match a leading path-element prefix of `target`? A glob with
/// syntax this matcher does not implement (`[...]`, `\`) counts as a
/// match, so an unrecognized private pattern never leaks a module path.
pub(crate) fn go_match_prefix_patterns(globs: &str, target: &str) -> bool {
    globs
        .split(',')
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .any(|glob| {
            let elements = glob.matches('/').count() + 1;
            let prefix: Vec<&str> = target.splitn(elements + 1, '/').take(elements).collect();
            prefix.len() == elements
                && (glob.contains(['[', '\\'])
                    || go_glob_match(glob.as_bytes(), prefix.join("/").as_bytes()))
        })
}

/// `path.Match` for `*` and `?` (neither crosses a `/`) and literals.
fn go_glob_match(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len())
            .take_while(|&i| i == 0 || name[i - 1] != b'/')
            .any(|i| go_glob_match(rest, &name[i..])),
        Some((b'?', rest)) => {
            name.first().is_some_and(|&c| c != b'/') && go_glob_match(rest, &name[1..])
        }
        Some((&c, rest)) => name.first() == Some(&c) && go_glob_match(rest, &name[1..]),
    }
}

/// go.sum's `h1:` dirhash over a module zip: sha256 of the sorted
/// `"{sha256hex(content)}  {entry name}\n"` lines, base64-encoded
/// (golang.org/x/mod/sumdb/dirhash Hash1/HashZip). Computed in memory
/// BEFORE extraction.
///
/// Runs in the ecosystem-agnostic service-download path whenever the
/// service reports a `dirhashH1`.
pub(crate) fn go_h1_of_zip(bytes: &[u8]) -> Result<String, String> {
    let ExtractCaps {
        entries: max_entries,
        entry_bytes: max_entry_bytes,
        total_bytes: max_total_bytes,
    } = extract_caps();
    use std::io::Read as _;
    let mut archive = zip_entry::package_archive(std::io::Cursor::new(bytes))
        .map_err(|e| format!("unreadable module zip: {e}"))?;
    if archive.len() > max_entries {
        return Err(format!("module zip exceeds {max_entries} entries"));
    }
    let mut files: Vec<(String, String)> = Vec::new();
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("unreadable module zip entry: {e}"))?;
        if file.is_dir() {
            continue; // go module zips carry files only
        }
        let name = zip_entry::name(&file);
        if name.contains('\n') {
            return Err("module zip entry name contains a newline".to_string());
        }
        let declared = file.size();
        if declared > max_entry_bytes {
            return Err(format!(
                "module zip entry `{name}` is {declared} bytes (cap {max_entry_bytes})"
            ));
        }
        // This hash runs before any other verifier. Bound the decompressed
        // bytes independently of the zip reader's declared-size checks.
        let mut hasher = Sha256::new();
        let mut entry_bytes: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("cannot read module zip entry `{name}`: {e}"))?;
            if n == 0 {
                break;
            }
            entry_bytes += n as u64;
            if entry_bytes > max_entry_bytes {
                return Err(format!(
                    "module zip entry `{name}` decompresses past the {max_entry_bytes}-byte cap"
                ));
            }
            hasher.update(&buf[..n]);
        }
        total += entry_bytes;
        if total > max_total_bytes {
            return Err(format!(
                "module zip decompresses past the {max_total_bytes}-byte cap"
            ));
        }
        files.push((name, hex::encode(hasher.finalize())));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    for (name, content_hex) in &files {
        h.update(format!("{content_hex}  {name}\n").as_bytes());
    }
    Ok(format!(
        "h1:{}",
        base64::engine::general_purpose::STANDARD.encode(h.finalize())
    ))
}

/// Verify a golang module zip's `h1:` dirhash against an expected value.
///
/// The vendoring service reports `dirhashH1` for golang artifacts (what
/// `go mod verify` checks); the service-download path uses this to confirm the
/// downloaded zip's CONTENTS — not just its bytes — match.
pub(crate) fn verify_go_h1(bytes: &[u8], expected_h1: &str) -> Result<(), String> {
    let actual = go_h1_of_zip(bytes)?;
    if actual == expected_h1 {
        Ok(())
    } else {
        Err(format!(
            "go module dirhash mismatch: service reports {expected_h1}, the downloaded zip \
             hashes to {actual}"
        ))
    }
}

/// Traversal-guarded zip extraction with an EXPLICIT required prefix
/// (`<module>@<version>/` — go module paths contain slashes, so a
/// first-component strip would be wrong). Same guard family as
/// [`extract_tgz`]; an entry outside the prefix fails the whole artifact.
/// `pub(crate)` so the golang service-download path can extract a downloaded
/// module zip (entries prefixed `{module}@{version}/`) into the vendor copy dir.
pub(crate) fn extract_zip_with_prefix(
    bytes: &[u8],
    dest: &Path,
    prefix: &str,
) -> Result<(), String> {
    extract_zip_with_prefix_skipping(bytes, dest, prefix, None)
}

/// [`extract_zip_with_prefix`], dropping any entry whose final path
/// component is `skip_file_name`.
pub(crate) fn extract_zip_with_prefix_skipping(
    bytes: &[u8],
    dest: &Path,
    prefix: &str,
    skip_file_name: Option<&str>,
) -> Result<(), String> {
    let ExtractCaps {
        entries: max_entries,
        entry_bytes: max_entry_bytes,
        total_bytes: max_total_bytes,
    } = extract_caps();
    use std::io::Read as _;
    let mut archive = zip_entry::package_archive(std::io::Cursor::new(bytes))
        .map_err(|e| format!("unreadable module zip: {e}"))?;
    if archive.len() > max_entries {
        return Err(format!("module zip exceeds {max_entries} entries"));
    }
    let mut out = EntrySink::new(dest).skipping(skip_file_name);
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("unreadable module zip entry: {e}"))?;
        if file.is_dir() {
            continue;
        }
        let name = zip_entry::name(&file);
        let Some(rel) = name.strip_prefix(prefix) else {
            return Err(format!(
                "module zip entry `{name}` lies outside `{prefix}` — refusing the artifact"
            ));
        };
        if !is_safe_relative_subpath(rel) {
            return Err(format!(
                "module zip entry `{name}` escapes the extraction dir — refusing the artifact"
            ));
        }
        // Bomb caps, same family as [`extract_zip`]: this path is reachable
        // WITHOUT the cap-enforcing dirhash pre-pass (the service-download
        // path when the service reports no `dirhashH1`), so it must bound
        // itself.
        let declared = file.size();
        if declared > max_entry_bytes {
            return Err(format!(
                "module zip entry `{name}` is {declared} bytes (cap {max_entry_bytes})"
            ));
        }
        total += declared;
        if total > max_total_bytes {
            return Err(format!(
                "module zip decompresses past the {max_total_bytes}-byte cap"
            ));
        }
        let mut target = out.open(Path::new(rel))?;
        // Hold the caps against the ACTUAL decompressed bytes too — the
        // declared size is header data a crafted zip can understate.
        let copied = drain_entry(&mut (&mut file).take(declared + 1), target.as_mut())
            .map_err(|e| format!("cannot extract `{rel}`: {e}"))?;
        if copied != declared {
            return Err(format!(
                "module zip entry `{name}` decompresses to {copied} bytes but declares \
                 {declared} — refusing the artifact"
            ));
        }
        set_entry_mode(target.as_ref(), zip_entry::is_executable(&file));
    }
    Ok(())
}

/// Capped download. http(s) only; [`crate::utils::http::read_capped`]
/// enforces [`MAX_DOWNLOAD_BYTES`] on the declared Content-Length AND the
/// actual stream (a lying server cannot blow past it). Every error quotes
/// the URL redacted (userinfo from a GOPROXY or `.npmrc` registry, a grant
/// token, a signed query), reqwest's own error text included.
pub(crate) async fn download(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    download_unredacted(client, url)
        .await
        .map_err(|e| crate::utils::redact::redact_urls_in(&e).into_owned())
}

async fn download_unredacted(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    // Named as one URL: quoted in a message and cut out of it again, it
    // would end at a `)` that a secret query value holds.
    let shown = crate::utils::redact::redact_url(url);
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(format!("refusing non-http(s) artifact URL `{shown}`"));
    }
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("GET {shown}: {}", network_error_detail(&e)))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("GET {shown}: HTTP {status}"));
    }
    crate::utils::http::read_capped(resp, MAX_DOWNLOAD_BYTES, "registry artifact")
        .await
        .map_err(|e| format!("{shown}: {e}"))
}

/// The registry client for bytes that socket-patch itself builds or
/// installs as fetched (a gem whose `extconf.rb` is about to run), and for
/// the checksum such bytes are verified against. A checksum read from the
/// registry that serves the archive vouches for it only when nobody on the
/// network path can rewrite both, so this client talks `https`, or plain
/// `http` to this machine (a local mirror, the hermetic tests), and nothing
/// else:
///
/// * a URL that is neither is refused before any request
///   ([`crate::utils::http::secure_url`]), and the request is made to the
///   URL that check parsed;
/// * a redirect that would leave `https`, or lead to another `http` host,
///   is not followed ([`crate::utils::http::no_downgrade_redirects`]);
/// * a plain-`http` request to this machine is sent straight to it, never
///   through a proxy. `HTTP_PROXY` / `ALL_PROXY` would otherwise carry it,
///   in clear text, to the proxy host, which is the network the loopback
///   exemption assumes it never reaches. An `https` request keeps the
///   system proxy: it is tunnelled, and still verified end to end.
///
/// One per run: it holds a connection pool for each of the two routes.
pub struct SecureRegistryClient {
    /// For `https` URLs, through the system proxy when there is one.
    https: RegistryClient,
    /// For plain `http` to this machine: no proxy. Built by the first such
    /// request (most runs make none).
    direct: std::sync::OnceLock<RegistryClient>,
}

impl Default for SecureRegistryClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureRegistryClient {
    pub fn new() -> Self {
        SecureRegistryClient {
            https: Self::builder()
                .build()
                .expect("failed to build registry HTTP client"),
            direct: std::sync::OnceLock::new(),
        }
    }

    fn builder() -> reqwest::ClientBuilder {
        registry_client_builder(USER_AGENT).redirect(crate::utils::http::no_downgrade_redirects())
    }

    /// [`download`] of `url`, over a transport nobody can rewrite.
    pub(crate) async fn download(&self, url: &str) -> Result<Vec<u8>, String> {
        let url = crate::utils::http::secure_url(url)
            .map_err(|why| format!("no request is made: {why}"))?;
        // `secure_url` passes https and loopback http alone, and no
        // redirect leads from https to http: the proxied client never
        // speaks plain http, and the direct one never uses a proxy.
        let client = if url.scheme() == "https" {
            &self.https
        } else {
            self.direct.get_or_init(|| {
                Self::builder()
                    .no_proxy()
                    .build()
                    .expect("failed to build registry HTTP client")
            })
        };
        download(client, url.as_str()).await
    }
}

/// Verify archive bytes against lock-recorded integrity. Berry cache checksums
/// require server metadata because they identify a different archive format.
pub fn artifact_matches_integrity(
    bytes: &[u8],
    _name: &str,
    integrity: &LockIntegrity,
) -> Result<(), String> {
    match integrity {
        LockIntegrity::BerryChecksum(_) => Err("a Yarn Berry cache checksum cannot verify tarball bytes; use the archive integrity supplied by the patch service".into()),
        other => verify_integrity(bytes, other).map_err(|e| match e {
            FetchError::Failed(d) | FetchError::Unverifiable(d) => d,
        }),
    }
}

/// Verify downloaded bytes against the lock-recorded verifier. Runs BEFORE
/// any disk write. Berry cache-zip checksums and go.sum dirhashes have
/// dedicated verifiers in their ecosystems' fetchers.
fn verify_integrity(bytes: &[u8], integrity: &LockIntegrity) -> Result<(), FetchError> {
    match integrity {
        LockIntegrity::Sri(sri) => verify_sri(bytes, sri).map_err(FetchError::Failed),
        LockIntegrity::TarSri(expected) => {
            let actual = crate::utils::digest::tar_sha512_sri(bytes).map_err(FetchError::Failed)?;
            if &actual == expected {
                Ok(())
            } else {
                Err(FetchError::Failed(
                    "uncompressed tar integrity mismatch".into(),
                ))
            }
        }
        LockIntegrity::Sha1Hex(expect) => {
            let actual = crate::utils::digest::sha1_hex_of(bytes);
            if &actual == expect {
                Ok(())
            } else {
                Err(FetchError::Failed(format!(
                    "sha1 mismatch: lockfile records {expect}, downloaded bytes hash to {actual}"
                )))
            }
        }
        LockIntegrity::Sha256Hex(expect) => {
            let actual = crate::utils::digest::sha256_hex_of(bytes);
            if actual.eq_ignore_ascii_case(expect) {
                Ok(())
            } else {
                Err(FetchError::Failed(format!(
                    "sha256 mismatch: lockfile records {expect}, downloaded bytes hash to {actual}"
                )))
            }
        }
        LockIntegrity::Sha256AnyOf(expected) => {
            let actual = crate::utils::digest::sha256_hex_of(bytes);
            if expected.iter().any(|e| actual.eq_ignore_ascii_case(e)) {
                Ok(())
            } else {
                Err(FetchError::Failed(format!(
                    "sha256 mismatch: downloaded bytes hash to {actual}, which is none of the {} digests the lockfile records",
                    expected.len()
                )))
            }
        }
        LockIntegrity::BerryChecksum(_) | LockIntegrity::GoH1(_) => Err(FetchError::Unverifiable(
            "verifier handled by a dedicated ecosystem fetcher".to_string(),
        )),
        LockIntegrity::None => Err(FetchError::Unverifiable(
            "no integrity recorded".to_string(),
        )),
    }
}

/// SRI verification: pick the strongest hash of a (possibly multi-hash,
/// whitespace-separated) SRI string and compare base64 digests.
///
/// `sha1` is accepted as a LAST resort (never preferred over sha256+): it is
/// the only integrity npm-era lockfile entries carry (yarn classic writes
/// `integrity sha1-…` for them), and it is the exact guarantee the package
/// manager itself enforces for those entries — refusing it would make every
/// legacy package unvendorable whenever the prebuilt-artifact service misses.
/// The bare-hex twin of this trust
/// decision already lives in the `LockIntegrity::Sha1Hex` arm above.
pub(crate) fn verify_sri(bytes: &[u8], sri: &str) -> Result<(), String> {
    let mut best: Option<(u8, &str, &str)> = None;
    for token in sri.split_whitespace() {
        let Some((algo, b64)) = token.split_once('-') else {
            continue;
        };
        let rank = match algo {
            "sha512" => 3,
            "sha384" => 2,
            "sha256" => 1,
            "sha1" => 0,
            _ => continue,
        };
        if best.map(|(r, _, _)| rank > r).unwrap_or(true) {
            best = Some((rank, algo, b64));
        }
    }
    let Some((_, algo, expect)) = best else {
        return Err(format!("no usable hash in SRI `{sri}`"));
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let actual = match algo {
        "sha512" => b64.encode(Sha512::digest(bytes)),
        "sha384" => b64.encode(Sha384::digest(bytes)),
        "sha1" => b64.encode(Sha1::digest(bytes)),
        _ => b64.encode(Sha256::digest(bytes)),
    };
    if actual == expect {
        Ok(())
    } else {
        Err(format!(
            "{algo} integrity mismatch: lockfile records {expect}, downloaded bytes hash to \
             {actual}"
        ))
    }
}

/// Strip the FIRST path component (npm's tarball semantics — usually
/// `package/`, but registry tarballs may use any prefix dir).
fn strip_first_component(path: &Path) -> Option<PathBuf> {
    let mut components = path.components();
    components.next()?;
    let rest = components.as_path();
    (!rest.as_os_str().is_empty()).then(|| rest.to_path_buf())
}

/// Traversal-guarded, mode-preserving tgz extraction (the same guard
/// family as `patch/package.rs::read_archive_to_map`, plus exec-bit
/// preservation: the deterministic re-pack reads modes from disk, so a
/// bytes-only extraction would silently strip bin scripts' exec bits).
/// Fails CLOSED on any traversal-shaped entry — a malicious tarball must
/// not half-extract.
///
/// `pub(crate)` so the cargo service-download path can extract a downloaded
/// `.crate` (tar.gz, single top-level `{name}-{version}/` prefix) into the
/// vendor copy dir — the same content the local `fresh_copy` produces.
pub(crate) fn extract_tgz(bytes: &[u8], dest: &Path) -> Result<(), String> {
    extract_tgz_skipping(bytes, dest, None)
}

/// [`extract_tgz`], dropping any entry whose final path component is
/// `skip_file_name` (the `fresh_copy` skip a vendor stage asks for).
pub(crate) fn extract_tgz_skipping(
    bytes: &[u8],
    dest: &Path,
    skip_file_name: Option<&str>,
) -> Result<(), String> {
    walk_tar_gz(
        bytes,
        dest,
        /*strip_first=*/ true,
        skip_file_name,
        /*strict=*/ false,
    )
}

/// [`extract_tgz`] that refuses the archive instead of skipping a symlink,
/// hardlink, device or FIFO entry (a directory artifact is committed as
/// extracted, so nothing the archive carries may be silently dropped).
pub(crate) fn extract_tgz_strict(bytes: &[u8], dest: &Path) -> Result<(), String> {
    walk_tar_gz(
        bytes, dest, /*strip_first=*/ true, None, /*strict=*/ true,
    )
}

/// Extract a `.gem`'s package content into `dest`. A `.gem` is a plain
/// (uncompressed) outer tar holding `data.tar.gz` (the lib files, at the ROOT
/// — no prefix dir), `metadata.gz`, and `checksums.yaml.gz`; only
/// `data.tar.gz` carries content a path source loads, so it is the only member
/// extracted (verbatim paths, no strip). Fails closed when the member is
/// missing or exceeds the size cap.
///
/// `pub(crate)` so the gem service-download path can extract a downloaded,
/// integrity-verified `.gem` into the vendor copy dir — the same content the
/// local `fresh_copy(installed_dir)` produces.
pub(crate) fn extract_gem_data(gem_bytes: &[u8], dest: &Path) -> Result<(), String> {
    extract_gem_data_skipping(gem_bytes, dest, None)
}

/// [`extract_gem_data`], dropping any entry whose final path component is
/// `skip_file_name`.
pub(crate) fn extract_gem_data_skipping(
    gem_bytes: &[u8],
    dest: &Path,
    skip_file_name: Option<&str>,
) -> Result<(), String> {
    extract_gem_data_with(gem_bytes, dest, skip_file_name, /*strict=*/ false)
}

/// [`extract_gem_data`] that refuses the archive instead of skipping a
/// symlink, hardlink, device or FIFO entry: the tree stands in for the one
/// RubyGems would install, so nothing the gem carries may be dropped.
pub(crate) fn extract_gem_data_strict(gem_bytes: &[u8], dest: &Path) -> Result<(), String> {
    extract_gem_data_with(gem_bytes, dest, None, /*strict=*/ true)
}

fn extract_gem_data_with(
    gem_bytes: &[u8],
    dest: &Path,
    skip_file_name: Option<&str>,
    strict: bool,
) -> Result<(), String> {
    use std::io::Read as _;
    let mut archive = tar::Archive::new(gem_bytes);
    for e in archive
        .entries()
        .map_err(|e| format!("unreadable .gem: {e}"))?
    {
        let mut e = e.map_err(|err| format!("unreadable .gem entry: {err}"))?;
        let is_data = e
            .path()
            .ok()
            .is_some_and(|p| p.as_os_str() == "data.tar.gz");
        if !is_data {
            continue;
        }
        if e.header().size().unwrap_or(u64::MAX) > MAX_DOWNLOAD_BYTES {
            return Err("data.tar.gz exceeds the size cap".into());
        }
        let mut buf = Vec::new();
        e.read_to_end(&mut buf)
            .map_err(|err| format!("cannot read data.tar.gz: {err}"))?;
        return walk_tar_gz(
            &buf,
            dest,
            /*strip_first=*/ false,
            skip_file_name,
            strict,
        );
    }
    Err("the .gem carries no data.tar.gz".to_string())
}

fn walk_tar_gz(
    bytes: &[u8],
    dest: &Path,
    strip_first: bool,
    skip_file_name: Option<&str>,
    strict: bool,
) -> Result<(), String> {
    let max_inflated = extract_caps().total_bytes;
    walk_tar_gz_within(
        bytes,
        dest,
        strip_first,
        skip_file_name,
        strict,
        max_inflated,
    )
}

/// [`walk_tar_gz`] of a tarball that may unpack to `max_inflated` bytes.
fn walk_tar_gz_within(
    bytes: &[u8],
    dest: &Path,
    strip_first: bool,
    skip_file_name: Option<&str>,
    strict: bool,
    max_inflated: u64,
) -> Result<(), String> {
    use crate::patch::archive_limits::{ArchiveLimits, Bounded};
    // The first byte past the cap fails the read. `Read::take` ends the
    // input there instead, and the tar parser takes an end of input between
    // two entries for the end of the archive: the tree was then extracted
    // without the entries past the cap, and without an error.
    let budget = ArchiveLimits::inflated_only(max_inflated).budget(bytes.len() as u64);
    let mut inflated = Bounded::new(flate2::read::GzDecoder::new(bytes), &budget);
    let walked = walk_tar(&mut inflated, dest, strip_first, skip_file_name, strict);
    if inflated.over() {
        return Err(format!(
            "tarball decompresses past the {max_inflated}-byte cap"
        ));
    }
    walked
}

/// [`walk_tar_gz`] over the tar stream `inflated`.
fn walk_tar(
    inflated: impl std::io::Read,
    dest: &Path,
    strip_first: bool,
    skip_file_name: Option<&str>,
    strict: bool,
) -> Result<(), String> {
    let ExtractCaps {
        entries: max_entries,
        entry_bytes: max_entry_bytes,
        ..
    } = extract_caps();
    let mut archive = tar::Archive::new(inflated);
    let mut out = EntrySink::new(dest).skipping(skip_file_name);
    let mut count = 0usize;
    for entry in archive
        .entries()
        .map_err(|e| format!("unreadable tarball: {e}"))?
    {
        let mut entry = entry.map_err(|e| format!("unreadable tarball entry: {e}"))?;
        count += 1;
        if count > max_entries {
            return Err(format!("tarball exceeds {max_entries} entries"));
        }
        // Regular files only: symlinks/hardlinks/devices never extract
        // (a symlink could redirect later entries out of the stage).
        let kind = entry.header().entry_type();
        if !kind.is_file() {
            if strict
                && !(kind.is_dir()
                    || kind.is_pax_global_extensions()
                    || kind.is_pax_local_extensions())
            {
                return Err(format!(
                    "tarball entry `{}` is not a regular file or directory — refusing the artifact",
                    entry
                        .path()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                ));
            }
            continue;
        }
        let raw = entry
            .path()
            .map_err(|e| format!("tarball entry has an undecodable path: {e}"))?
            .into_owned();
        let rel = if strip_first {
            match strip_first_component(&raw) {
                Some(rel) => rel,
                None => continue, // a bare prefix-level file — not package content
            }
        } else {
            raw.clone()
        };
        let rel_str = rel.to_string_lossy();
        if !is_safe_relative_subpath(&rel_str) {
            return Err(format!(
                "tarball entry `{}` escapes the extraction dir — refusing the artifact",
                raw.display()
            ));
        }
        let size = entry.header().size().unwrap_or(u64::MAX);
        if size > max_entry_bytes {
            return Err(format!(
                "tarball entry `{rel_str}` is {size} bytes (cap {max_entry_bytes})"
            ));
        }
        let mut target = out.open(&rel)?;
        let mode = entry.header().mode().unwrap_or(0o644);
        drain_entry(&mut entry, target.as_mut())
            .map_err(|e| format!("cannot extract `{rel_str}`: {e}"))?;
        set_entry_mode(target.as_ref(), mode & 0o111 != 0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::npm_tarball_is_conventional as conventional;

    #[test]
    fn conventional_tarball_url_matches_what_pms_derive() {
        let base = "https://registry.npmjs.org";
        assert!(conventional(
            base,
            "left-pad",
            "1.3.0",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
        ));
        // pnpm ignores the scheme; yarn equates npmjs and yarnpkg.
        assert!(conventional(
            base,
            "left-pad",
            "1.3.0",
            "http://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
        ));
        assert!(conventional(
            base,
            "left-pad",
            "1.3.0",
            "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz"
        ));
        // Scoped names: `/` or `%2f` between scope and name.
        assert!(conventional(
            base,
            "@s/p",
            "1.0.0",
            "https://registry.npmjs.org/@s/p/-/p-1.0.0.tgz"
        ));
        assert!(conventional(
            base,
            "@s/p",
            "1.0.0",
            "https://registry.npmjs.org/@s%2fp/-/p-1.0.0.tgz"
        ));
        // A trailing slash on the base changes nothing.
        assert!(conventional(
            "https://r.example/npm/",
            "a",
            "1.0.0",
            "https://r.example/npm/a/-/a-1.0.0.tgz"
        ));
    }

    #[test]
    fn unconventional_tarball_urls_are_recorded() {
        let base = "https://r.example";
        // Another host, another path, another leaf, another version.
        assert!(!conventional(
            base,
            "a",
            "1.0.0",
            "https://cdn.example/a/-/a-1.0.0.tgz"
        ));
        assert!(!conventional(
            base,
            "a",
            "1.0.0",
            "https://r.example/files/a/1.0.0.tgz"
        ));
        assert!(!conventional(
            base,
            "@s/p",
            "1.0.0",
            "https://r.example/download/@s/p/1.0.0/abc"
        ));
        assert!(!conventional(
            base,
            "a",
            "1.0.0",
            "https://r.example/a/-/a-1.0.1.tgz"
        ));
        // yarnpkg is only npmjs's alias, not a prefix match.
        assert!(!conventional(
            "https://registry.npmjs.org",
            "a",
            "1.0.0",
            "https://registry.yarnpkg.com.evil/a/-/a-1.0.0.tgz"
        ));
    }

    use super::*;
    use crate::crawlers::go_crawler::encode_module_path;

    /// Build a gzipped tarball with the given `(path, bytes, exec)` entries.
    fn make_tgz(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (path, bytes, exec) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(if *exec { 0o755 } else { 0o644 });
            header.set_cksum();
            builder.append_data(&mut header, path, *bytes).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn sri_of(bytes: &[u8]) -> String {
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(bytes))
        )
    }

    /// Wherever the cap falls in a tarball, the extraction either writes
    /// every file or fails. A cap between two entries used to end it with
    /// the files before the cap written and no error: a tree short of the
    /// rest, taken for the whole package.
    #[test]
    fn a_tarball_past_the_unpacked_cap_fails_instead_of_extracting_short() {
        let first = [1u8; 700];
        let second = [2u8; 300];
        let tgz = make_tgz(&[
            ("pkg/first.bin", &first, false),
            ("pkg/second.bin", &second, false),
        ]);
        // Three blocks for the first file (its header and 700 bytes), two
        // for the second, and one block of the end-of-archive marker: all
        // the extractor reads.
        let (second_entry, consumed) = (3 * 512, 6 * 512);
        let around_each_block = (0..=consumed + 1024)
            .step_by(512)
            .flat_map(|block: u64| [block.saturating_sub(1), block, block + 1]);
        for cap in around_each_block {
            let tmp = tempfile::tempdir().unwrap();
            let extracted = walk_tar_gz_within(&tgz, tmp.path(), true, None, true, cap);
            if cap >= consumed {
                assert_eq!(extracted, Ok(()), "cap {cap}");
                assert_eq!(std::fs::read(tmp.path().join("first.bin")).unwrap(), first);
                assert_eq!(
                    std::fs::read(tmp.path().join("second.bin")).unwrap(),
                    second
                );
            } else {
                assert_eq!(
                    extracted,
                    Err(format!("tarball decompresses past the {cap}-byte cap")),
                    "cap {cap}"
                );
            }
        }
        // The cap that was silent: exactly where the second entry starts.
        let tmp = tempfile::tempdir().unwrap();
        assert!(walk_tar_gz_within(&tgz, tmp.path(), true, None, true, second_entry).is_err());
    }

    #[test]
    fn tarball_url_forms() {
        assert_eq!(
            npm_tarball_url(DEFAULT_NPM_REGISTRY, "left-pad", "1.3.0"),
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
        );
        assert_eq!(
            npm_tarball_url(DEFAULT_NPM_REGISTRY, "@scope/pkg", "2.0.0"),
            "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
            "the scope stays in the path; the leaf uses the bare name"
        );
    }

    #[test]
    fn sri_picks_strongest_hash_and_compares() {
        let bytes = b"hello";
        let good = sri_of(bytes);
        assert!(verify_sri(bytes, &good).is_ok());
        // Multi-hash: a wrong sha256 alongside the right sha512 still passes
        // (strongest wins), and vice versa fails.
        let multi = format!("sha256-WRONG= {good}");
        assert!(verify_sri(bytes, &multi).is_ok());
        let bad = sri_of(b"other");
        assert!(verify_sri(bytes, &bad).is_err());
        assert!(
            verify_sri(bytes, "md5-abc=").is_err(),
            "unknown algos refuse"
        );
    }

    #[test]
    fn sri_sha1_is_accepted_as_last_resort() {
        use base64::Engine as _;
        let bytes = b"hello";
        let sha1_b64 = base64::engine::general_purpose::STANDARD.encode(Sha1::digest(bytes));
        // npm-era lockfile entries carry ONLY `sha1-…`; it must verify…
        assert!(
            verify_sri(bytes, &format!("sha1-{sha1_b64}")).is_ok(),
            "sha1-only SRI must be usable"
        );
        // …and still be a REAL check, not a fail-open.
        let wrong = base64::engine::general_purpose::STANDARD.encode(Sha1::digest(b"other"));
        assert!(
            verify_sri(bytes, &format!("sha1-{wrong}")).is_err(),
            "sha1 mismatch must refuse"
        );
        // sha1 never outranks a stronger hash: a correct sha1 alongside a
        // wrong sha512 fails (strongest wins), the reverse passes.
        let sha512_good = sri_of(bytes);
        assert!(verify_sri(bytes, &format!("sha1-{sha1_b64} sha512-WRONG=")).is_err());
        assert!(verify_sri(bytes, &format!("sha1-{wrong} {sha512_good}")).is_ok());
    }

    #[test]
    fn extraction_strips_first_component_whatever_its_name() {
        let tgz = make_tgz(&[("weird-prefix/package.json", b"{}", false)]);
        let tmp = tempfile::tempdir().unwrap();
        extract_tgz(&tgz, tmp.path()).unwrap();
        assert!(tmp.path().join("package.json").is_file());
    }

    #[test]
    fn traversal_entries_fail_closed() {
        // The tar crate refuses to WRITE `..` paths, so craft the header
        // name bytes directly — exactly what a hostile tarball would carry.
        for evil in ["package/../../escape.js", "package/x/../../../up.js"] {
            let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            let mut header = tar::Header::new_gnu();
            {
                let name = &mut header.as_gnu_mut().unwrap().name;
                name[..evil.len()].copy_from_slice(evil.as_bytes());
            }
            header.set_size(4);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &b"evil"[..]).unwrap();
            let tgz = builder.into_inner().unwrap().finish().unwrap();

            let tmp = tempfile::tempdir().unwrap();
            let err = extract_tgz(&tgz, tmp.path()).unwrap_err();
            assert!(err.contains("escapes"), "{evil}: {err}");
            assert!(
                std::fs::read_dir(tmp.path()).unwrap().next().is_none(),
                "nothing may extract from a traversal-bearing tarball"
            );
        }
    }

    /// Build a go module zip in memory (files only, `module@version/`
    /// prefix — the go zip layout).
    fn make_module_zip(prefix: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, bytes) in files {
            writer
                .start_file(
                    format!("{prefix}{name}"),
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated),
                )
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    /// Independent spec-mirror of dirhash Hash1/HashZip, structured
    /// differently from the production fn to catch encoding slips.
    fn spec_h1(files: &[(&str, &[u8])], prefix: &str) -> String {
        // dirhash.Hash1 sorts the FILE NAMES, then emits one line per file.
        let mut named: Vec<(String, &[u8])> = files
            .iter()
            .map(|(name, bytes)| (format!("{prefix}{name}"), *bytes))
            .collect();
        named.sort_by(|a, b| a.0.cmp(&b.0));
        let lines: Vec<String> = named
            .iter()
            .map(|(name, bytes)| format!("{}  {name}\n", hex::encode(Sha256::digest(bytes))))
            .collect();
        let digest = Sha256::digest(lines.concat().as_bytes());
        format!(
            "h1:{}",
            base64::engine::general_purpose::STANDARD.encode(digest)
        )
    }

    #[test]
    fn go_escape_uppercase_and_zip_prefix_guards() {
        assert_eq!(
            encode_module_path("github.com/Azure/azure-sdk"),
            "github.com/!azure/azure-sdk"
        );
        assert_eq!(encode_module_path("v1.0.0-RC1"), "v1.0.0-!r!c1");

        // An entry outside the module prefix fails the whole artifact.
        let zip_bytes = make_module_zip("github.com/x/y@v1.0.0/", &[("go.mod", b"m\n")]);
        let tmp = tempfile::tempdir().unwrap();
        let err =
            extract_zip_with_prefix(&zip_bytes, tmp.path(), "github.com/OTHER@v1/").unwrap_err();
        assert!(err.contains("outside"), "{err}");
    }

    #[test]
    fn zip_extraction_and_hashing_use_the_header_name() {
        use crate::utils::zip_entry::testing::with_unicode_path;

        let dir = tempfile::tempdir().unwrap();
        let alias = with_unicode_path(b"alias.txt", false);
        assert!(extract_zip(&alias, dir.path(), false).is_err());
        assert!(go_h1_of_zip(&alias).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        let stale = with_unicode_path(b"before.txt", true);
        extract_zip(&stale, dir.path(), false).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("note.txt")).unwrap(),
            b"notes"
        );
        assert!(go_h1_of_zip(&stale).is_ok());
    }

    /// Build a zip with the given `(path, bytes)` entries.
    fn make_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, bytes) in files {
            writer
                .start_file(
                    name.to_string(),
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated),
                )
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    #[serial_test::serial]
    fn goproxy_base_splits_on_pipe_separator() {
        const MODULE: &str = "example.com/m";
        // GOPROXY is a comma- OR pipe-separated list (go help goproxy); a
        // pipe-separated value must yield the first usable proxy, not a
        // `https://a|b`-shaped base that builds an unparseable URL.
        let _env = crate::test_env::EnvGuard::many([
            ("SOCKET_GOPROXY", None),
            (
                "GOPROXY",
                Some("https://athens.example|https://proxy.golang.org|direct"),
            ),
        ]);
        let piped = goproxy_base(MODULE);
        let _mixed_env =
            crate::test_env::EnvGuard::set("GOPROXY", "https://mirror.example/,direct");
        let mixed = goproxy_base(MODULE);
        assert_eq!(piped.as_deref(), Ok("https://athens.example"));
        assert_eq!(mixed.as_deref(), Ok("https://mirror.example"));
    }

    /// Binary-patch a single-entry zip's DECLARED uncompressed size (local
    /// header + central directory) — the exact lie a crafted artifact can
    /// carry. The CRC and deflate stream stay honest so the zip reader
    /// detects the mismatch when it reaches the first excess byte.
    fn patch_declared_uncompressed_size(zip_bytes: &mut [u8], lie: u32) {
        assert_eq!(&zip_bytes[0..4], b"PK\x03\x04", "local file header");
        zip_bytes[22..26].copy_from_slice(&lie.to_le_bytes());
        let cd = (0..zip_bytes.len() - 4)
            .rev()
            .find(|&i| &zip_bytes[i..i + 4] == b"PK\x01\x02")
            .expect("central directory header");
        zip_bytes[cd + 24..cd + 28].copy_from_slice(&lie.to_le_bytes());
    }

    #[test]
    fn zip_entry_lying_declared_size_fails_closed() {
        // The size caps must hold against the ACTUAL decompressed bytes: an
        // entry declaring 1 byte while its deflate stream inflates to 4096
        // must refuse, not extract the full content past the caps.
        let content = vec![0x42u8; 4096];
        let mut zip_bytes = make_zip(&[("a.bin", &content)]);
        patch_declared_uncompressed_size(&mut zip_bytes, 1);
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_zip(&zip_bytes, tmp.path(), false).unwrap_err();
        assert!(
            err.contains("larger than its declared uncompressed size"),
            "{err}"
        );
    }

    #[test]
    fn module_zip_extraction_enforces_size_caps() {
        // extract_zip_with_prefix is reachable without the cap-enforcing
        // dirhash pre-pass (the service-download path when the service
        // reports no `dirhashH1`), so it must carry the bomb caps itself.
        let prefix = "github.com/x/y@v1.0.0/";
        let mut zip_bytes = make_module_zip(prefix, &[("big.bin", &[0u8; 16])]);
        patch_declared_uncompressed_size(&mut zip_bytes, (MAX_ENTRY_BYTES + 1) as u32);
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_zip_with_prefix(&zip_bytes, tmp.path(), prefix).unwrap_err();
        assert!(err.contains("cap"), "{err}");

        // And the actual-bytes guard: declared-small, inflates bigger.
        let content = vec![0x42u8; 4096];
        let mut zip_bytes = make_module_zip(prefix, &[("lie.bin", &content)]);
        patch_declared_uncompressed_size(&mut zip_bytes, 1);
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_zip_with_prefix(&zip_bytes, tmp.path(), prefix).unwrap_err();
        assert!(
            err.contains("larger than its declared uncompressed size"),
            "{err}"
        );
    }

    /// The extractors run `f` against `caps` on this thread.
    fn with_caps<T>(caps: ExtractCaps, f: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                TEST_EXTRACT_CAPS.with(|caps| caps.set(None));
            }
        }
        TEST_EXTRACT_CAPS.with(|set| set.set(Some(caps)));
        let _reset = Reset;
        f()
    }

    /// Caps a fixture can reach: 64 KiB an entry, 256 KiB in all, 40 entries.
    const SMALL_CAPS: ExtractCaps = ExtractCaps {
        entries: 40,
        entry_bytes: 64 * 1024,
        total_bytes: 256 * 1024,
    };

    /// The caps are the one set every path holds a package to, and there is
    /// no limit on one entry below what the package may unpack to: it was
    /// 128 MiB, which refused the 135.7 MiB file of `@next/swc-linux-x64-gnu`.
    /// An entry as large as the whole is taken, shown against small caps.
    #[test]
    fn an_entry_may_be_as_large_as_the_package() {
        assert_eq!(MAX_ENTRIES, 200_000);
        assert_eq!(MAX_ENTRY_BYTES, 1024 * 1024 * 1024);
        assert_eq!(MAX_TOTAL_DECOMPRESSED_BYTES, MAX_ENTRY_BYTES);
        assert_eq!(MAX_DOWNLOAD_BYTES, 256 * 1024 * 1024);
        assert_eq!(EXTRACT_CAPS.entry_bytes, EXTRACT_CAPS.total_bytes);

        let caps = ExtractCaps {
            entry_bytes: SMALL_CAPS.total_bytes,
            ..SMALL_CAPS
        };
        let whole = vec![0u8; caps.total_bytes as usize];
        let zip_bytes = make_module_zip("m@v1/", &[("big.bin", &whole)]);
        let h1 = with_caps(caps, || go_h1_of_zip(&zip_bytes)).unwrap();
        assert!(h1.starts_with("h1:"), "{h1}");
        let tmp = tempfile::tempdir().unwrap();
        with_caps(caps, || {
            extract_zip_with_prefix(&zip_bytes, tmp.path(), "m@v1/")
        })
        .unwrap();
        // Against the caps as they were in proportion, an entry of a
        // quarter of the whole at most, the same zip is refused.
        let err = with_caps(SMALL_CAPS, || go_h1_of_zip(&zip_bytes)).unwrap_err();
        assert!(err.contains("cap"), "{err}");
    }

    #[test]
    fn go_h1_caps_actual_decompressed_bytes() {
        // A module zip whose entry DECLARES a tiny size while its deflate
        // stream inflates past the per-entry cap must refuse instead of
        // hashing unbounded decompressed bytes (a capped download can still
        // inflate ~1000x; the declared-size checks alone are bypassable).
        // Run against a small cap: at the real one this was a gigabyte of
        // zeros, allocated, deflated and inflated.
        let big = vec![0u8; (SMALL_CAPS.entry_bytes + 4096) as usize];
        let mut zip_bytes = make_module_zip("m@v1/", &[("big.bin", &big)]);
        patch_declared_uncompressed_size(&mut zip_bytes, 4096);
        let err = with_caps(SMALL_CAPS, || go_h1_of_zip(&zip_bytes)).unwrap_err();
        assert!(
            err.contains("larger than its declared uncompressed size"),
            "{err}"
        );
        // An entry of exactly the cap is hashed.
        let at_the_cap = vec![0u8; SMALL_CAPS.entry_bytes as usize];
        let zip_bytes = make_module_zip("m@v1/", &[("big.bin", &at_the_cap)]);
        with_caps(SMALL_CAPS, || go_h1_of_zip(&zip_bytes)).unwrap();
    }

    #[test]
    fn oversized_entry_header_fails_closed() {
        // A header CLAIMING more than the per-entry cap fails before any
        // attempt to read that much data.
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_path("package/huge.bin").unwrap();
        header.set_size(MAX_ENTRY_BYTES + 1);
        header.set_mode(0o644);
        header.set_cksum();
        // Intentionally append no data: the size check fires first.
        let inner = {
            use std::io::Write as _;
            builder.get_mut().write_all(&header.as_bytes()[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap()
        };
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_tgz(&inner, tmp.path()).unwrap_err();
        assert!(
            err.contains("cap") || err.contains("unreadable"),
            "oversize header fails closed: {err}"
        );
    }

    /// #344: GOPROXY / GOPRIVATE / GONOPROXY written with `go env -w` (the
    /// `$GOENV` file) are honored like the environment variables: a private
    /// module is refused rather than requested from the public proxy, and a
    /// mirror is used. The environment still wins over the file.
    #[test]
    #[serial_test::serial]
    fn goproxy_base_reads_the_go_env_file() {
        let keys = [
            "GOENV",
            "GOPROXY",
            "GOPRIVATE",
            "GONOPROXY",
            "SOCKET_GOPROXY",
        ];
        let _env = crate::test_env::EnvGuard::many(keys.map(|k| (k, None::<&str>)));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("env");
        std::fs::write(
            &file,
            "GOPROXY=http://127.0.0.1:18702\nGOPRIVATE=example.com\n",
        )
        .unwrap();
        std::env::set_var("GOENV", &file);
        let private = goproxy_base("example.com/upstream");
        let public = goproxy_base("golang.org/x/text");
        std::env::set_var("GOPROXY", "https://env.example");
        let env_wins = goproxy_base("golang.org/x/text");
        std::env::set_var("GOENV", "off");
        std::env::remove_var("GOPROXY");
        let off = goproxy_base("example.com/upstream");
        let err = private.unwrap_err();
        assert!(err.contains("matches GOPRIVATE"), "{err}");
        assert_eq!(public.as_deref(), Ok("http://127.0.0.1:18702"));
        assert_eq!(env_wins.as_deref(), Ok("https://env.example"));
        assert_eq!(off.as_deref(), Ok(DEFAULT_GOPROXY));
    }

    #[test]
    #[serial_test::serial]
    fn goproxy_base_env_precedence() {
        const MODULE: &str = "example.com/m";
        // No `go env -w` file: the developer's own must not leak in.
        let _env = crate::test_env::EnvGuard::many([
            ("SOCKET_GOPROXY", None),
            ("GOPROXY", None),
            ("GOENV", Some("off")),
        ]);

        // SOCKET_GOPROXY wins over GOPROXY (trailing slash trimmed).
        std::env::set_var("SOCKET_GOPROXY", "https://socket.example/");
        std::env::set_var("GOPROXY", "https://ignored.example");
        let socket_wins = goproxy_base(MODULE);
        // An EMPTY SOCKET_GOPROXY falls through to GOPROXY.
        std::env::set_var("SOCKET_GOPROXY", "");
        std::env::set_var("GOPROXY", "https://fallback.example");
        let empty_falls_through = goproxy_base(MODULE);
        // Neither set → the default proxy.
        std::env::remove_var("SOCKET_GOPROXY");
        std::env::remove_var("GOPROXY");
        let neither = goproxy_base(MODULE);
        // A GOPROXY led by direct/off consults no proxy: refused, never the
        // default proxy.
        std::env::set_var("GOPROXY", "direct,off");
        let no_proxy = goproxy_base(MODULE);
        assert_eq!(socket_wins.as_deref(), Ok("https://socket.example"));
        assert_eq!(
            empty_falls_through.as_deref(),
            Ok("https://fallback.example")
        );
        assert_eq!(neither.as_deref(), Ok(DEFAULT_GOPROXY));
        assert!(no_proxy.is_err(), "{no_proxy:?}");
    }

    #[test]
    fn zip_traversal_entries_fail_closed() {
        // ZipWriter::start_file accepts raw names — exactly what a hostile
        // artifact carries. Nothing may extract from a traversal-bearing zip.
        let evil = make_zip(&[("../evil.txt", b"evil")]);
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_zip(&evil, tmp.path(), /*strip_first=*/ false).unwrap_err();
        assert!(err.contains("escapes"), "{err}");
        assert!(
            std::fs::read_dir(tmp.path()).unwrap().next().is_none(),
            "nothing may extract from a traversal-bearing zip"
        );

        // With strip_first, the REMAINDER after the strip is what must hold.
        let evil = make_zip(&[("pfx/../../up.txt", b"evil")]);
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_zip(&evil, tmp.path(), /*strip_first=*/ true).unwrap_err();
        assert!(err.contains("escapes"), "{err}");
        assert!(std::fs::read_dir(tmp.path()).unwrap().next().is_none());
    }

    #[test]
    fn zip_dir_entries_skip_across_extractors() {
        // One zip with an explicit directory entry drives all three zip
        // consumers: a dir entry neither errors nor materializes anywhere.
        use std::io::Write as _;
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .add_directory("m@v1/d", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer
            .start_file(
                "m@v1/go.mod",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        writer.write_all(b"module m\n").unwrap();
        let bytes = writer.finish().unwrap().into_inner();

        let tmp = tempfile::tempdir().unwrap();
        extract_zip(&bytes, tmp.path(), /*strip_first=*/ false).unwrap();
        assert!(tmp.path().join("m@v1/go.mod").is_file());
        assert!(
            !tmp.path().join("m@v1/d").exists(),
            "dir entry must not materialize"
        );

        // The dirhash covers FILES only — the dir entry must not add a line.
        assert_eq!(
            go_h1_of_zip(&bytes).unwrap(),
            spec_h1(&[("go.mod", b"module m\n")], "m@v1/"),
            "dir entries must not contribute dirhash lines"
        );

        let tmp = tempfile::tempdir().unwrap();
        extract_zip_with_prefix(&bytes, tmp.path(), "m@v1/").unwrap();
        assert!(tmp.path().join("go.mod").is_file());
        assert!(!tmp.path().join("d").exists());
    }

    /// An entry's name is read by its UTF-8 flag, as `utils::zip_entry`
    /// has it, in the extraction, the prefixed extraction and the dirhash
    /// alike: a UTF-8 name written without the flag is extracted, and
    /// hashed, at its CP437 spelling. That is the path an earlier release
    /// recorded in a ledger's file inventory.
    #[test]
    fn an_unflagged_entry_name_is_read_as_cp437() {
        use crate::patch::jar_members::testing::without_utf8_flag;
        // `m@v1/ünï.go`, and the name's bytes read as CP437.
        const NAME: &str = "m@v1/\u{fc}n\u{ef}.go";
        const AS_CP437: &str = "\u{251c}\u{255d}n\u{251c}\u{bb}.go";
        let flagged = make_zip(&[(NAME, b"package m\n")]);
        let unflagged = without_utf8_flag(flagged.clone());
        let names = |dir: &Path| -> Vec<String> {
            std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };

        let tmp = tempfile::tempdir().unwrap();
        extract_zip(&unflagged, tmp.path(), /*strip_first=*/ true).unwrap();
        assert_eq!(names(tmp.path()), [AS_CP437]);

        let tmp = tempfile::tempdir().unwrap();
        extract_zip_with_prefix(&unflagged, tmp.path(), "m@v1/").unwrap();
        assert_eq!(names(tmp.path()), [AS_CP437]);

        assert_eq!(
            go_h1_of_zip(&unflagged).unwrap(),
            spec_h1(&[(AS_CP437, b"package m\n")], "m@v1/")
        );
        // With the flag the name is the UTF-8 one.
        assert_eq!(
            go_h1_of_zip(&flagged).unwrap(),
            spec_h1(&[("\u{fc}n\u{ef}.go", b"package m\n")], "m@v1/")
        );
    }

    /// An entry's exec bit is read from the mode its external attributes
    /// carry whatever host the archive says wrote it, in the planned
    /// extraction and in the prefixed one.
    #[test]
    fn an_exec_bit_is_read_from_an_archive_written_on_dos() {
        use crate::utils::zip_entry::testing::written_on_dos;
        let unix = make_zip_with_modes(&[
            ("m@v1/tool.sh", b"#!/bin/sh\n", 0o755),
            ("m@v1/doc.txt", b"doc", 0o644),
        ]);
        for archive in [written_on_dos(unix.clone()), unix] {
            let dest = tempfile::tempdir().unwrap();
            let plan = plan_zip(&archive, dest.path(), /*strip_first=*/ true, None).unwrap();
            let exec: Vec<(&str, bool)> = plan
                .entries
                .iter()
                .map(|entry| (entry.rel_str.as_str(), entry.exec))
                .collect();
            assert_eq!(exec, [("tool.sh", true), ("doc.txt", false)]);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let dest = tempfile::tempdir().unwrap();
                extract_zip_with_prefix(&archive, dest.path(), "m@v1/").unwrap();
                let mode = |name: &str| {
                    let meta = std::fs::metadata(dest.path().join(name)).unwrap();
                    meta.permissions().mode() & 0o111
                };
                assert_eq!((mode("tool.sh"), mode("doc.txt")), (0o111, 0));
            }
        }
    }

    #[test]
    fn strip_first_drops_bare_top_level_entries() {
        // A single-component entry alongside prefixed content is silently
        // dropped — not extracted, not fatal — in both archive flavors.
        let zip_bytes = make_zip(&[("TOPFILE", b"loose"), ("pfx/composer.json", b"{}")]);
        let tmp = tempfile::tempdir().unwrap();
        extract_zip(&zip_bytes, tmp.path(), /*strip_first=*/ true).unwrap();
        assert!(tmp.path().join("composer.json").is_file());
        assert_eq!(
            std::fs::read_dir(tmp.path()).unwrap().count(),
            1,
            "the bare top-level zip entry must not extract anywhere"
        );

        let tgz = make_tgz(&[
            ("toplevel", b"loose", false),
            ("package/package.json", b"{}", false),
        ]);
        let tmp = tempfile::tempdir().unwrap();
        extract_tgz(&tgz, tmp.path()).unwrap();
        assert!(tmp.path().join("package.json").is_file());
        assert_eq!(
            std::fs::read_dir(tmp.path()).unwrap().count(),
            1,
            "the bare top-level tar entry must not extract anywhere"
        );
    }

    #[test]
    fn module_zip_prefix_interior_traversal_fails_closed() {
        // An entry INSIDE the prefix whose remainder escapes — distinct from
        // the outside-prefix refusal — must fail the whole artifact.
        let zip_bytes = make_module_zip("github.com/x/y@v1.0.0/", &[("../evil", b"evil")]);
        let tmp = tempfile::tempdir().unwrap();
        let err =
            extract_zip_with_prefix(&zip_bytes, tmp.path(), "github.com/x/y@v1.0.0/").unwrap_err();
        assert!(err.contains("escapes"), "{err}");
        assert!(
            std::fs::read_dir(tmp.path()).unwrap().next().is_none(),
            "nothing may extract from a traversal-bearing module zip"
        );
    }

    #[test]
    fn module_zip_newline_in_name_fails_closed() {
        // dirhash is line-oriented: a newline inside an entry name could
        // forge another file's hash line, so it must refuse outright.
        let zip_bytes = make_module_zip("m@v1/", &[("a\nb", b"x")]);
        let err = go_h1_of_zip(&zip_bytes).unwrap_err();
        assert!(err.contains("newline"), "{err}");
    }

    #[test]
    fn zip_declared_entry_size_over_cap_fails_closed() {
        // A DECLARED size past the per-entry cap refuses before any read —
        // in the plain extractor and in the dirhash pre-pass (the prefix
        // extractor's twin is covered by module_zip_extraction_enforces_size_caps).
        let mut zip_bytes = make_zip(&[("a.bin", &[0u8; 16])]);
        patch_declared_uncompressed_size(&mut zip_bytes, (MAX_ENTRY_BYTES + 1) as u32);
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_zip(&zip_bytes, tmp.path(), false).unwrap_err();
        assert!(err.contains("cap"), "{err}");
        assert!(std::fs::read_dir(tmp.path()).unwrap().next().is_none());

        let mut zip_bytes = make_module_zip("m@v1/", &[("big.bin", &[0u8; 16])]);
        patch_declared_uncompressed_size(&mut zip_bytes, (MAX_ENTRY_BYTES + 1) as u32);
        let err = go_h1_of_zip(&zip_bytes).unwrap_err();
        assert!(err.contains("cap"), "{err}");
    }

    #[test]
    fn entry_count_caps_fail_closed() {
        // One entry more than the cap, run against a cap of 40 (at the real
        // one this built two archives of 200,001 entries): the zip caps
        // refuse up front (archive.len()
        // is header data), the tar cap refuses during iteration. Entries are
        // empty/dir-typed so the fixtures stay small and nothing extracts.
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for i in 0..=SMALL_CAPS.entries {
            writer
                .start_file(
                    format!("m@v1/f{i}"),
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored),
                )
                .unwrap();
        }
        let zip_bytes = writer.finish().unwrap().into_inner();
        let tmp = tempfile::tempdir().unwrap();
        let err = with_caps(SMALL_CAPS, || extract_zip(&zip_bytes, tmp.path(), false)).unwrap_err();
        assert!(err.contains("entries"), "{err}");
        assert!(std::fs::read_dir(tmp.path()).unwrap().next().is_none());
        let err = with_caps(SMALL_CAPS, || go_h1_of_zip(&zip_bytes)).unwrap_err();
        assert!(err.contains("entries"), "{err}");
        let tmp = tempfile::tempdir().unwrap();
        let err = with_caps(SMALL_CAPS, || {
            extract_zip_with_prefix(&zip_bytes, tmp.path(), "m@v1/")
        })
        .unwrap_err();
        assert!(err.contains("entries"), "{err}");

        // Tar twin: dir-typed entries count toward the cap without any
        // extraction work (the file-type skip runs after the count check).
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for i in 0..=SMALL_CAPS.entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("package/d{i}"), std::io::empty())
                .unwrap();
        }
        let tgz = builder.into_inner().unwrap().finish().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let err = with_caps(SMALL_CAPS, || extract_tgz(&tgz, tmp.path())).unwrap_err();
        assert!(err.contains("entries"), "{err}");

        // At the cap, not past it.
        let names: Vec<String> = (0..SMALL_CAPS.entries).map(|i| format!("f{i}")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
        let at_the_cap = make_module_zip("m@v1/", &files);
        with_caps(SMALL_CAPS, || go_h1_of_zip(&at_the_cap)).unwrap();
        assert_eq!(EXTRACT_CAPS.entries, 200_000);
    }

    #[test]
    fn tar_link_entries_never_materialize() {
        // Symlinks and hardlinks are silently skipped: a link could redirect
        // later entries out of the stage, so neither may land on disk while
        // regular siblings still extract.
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut lh = tar::Header::new_gnu();
        lh.set_path("package/link").unwrap();
        lh.set_link_name("../../etc/passwd").unwrap();
        lh.set_entry_type(tar::EntryType::Symlink);
        lh.set_size(0);
        lh.set_mode(0o777);
        lh.set_cksum();
        builder.append(&lh, std::io::empty()).unwrap();
        let mut hh = tar::Header::new_gnu();
        hh.set_path("package/hard").unwrap();
        hh.set_link_name("package/package.json").unwrap();
        hh.set_entry_type(tar::EntryType::Link);
        hh.set_size(0);
        hh.set_mode(0o644);
        hh.set_cksum();
        builder.append(&hh, std::io::empty()).unwrap();
        let mut fh = tar::Header::new_gnu();
        fh.set_size(2);
        fh.set_mode(0o644);
        fh.set_cksum();
        builder
            .append_data(&mut fh, "package/package.json", &b"{}"[..])
            .unwrap();
        let tgz = builder.into_inner().unwrap().finish().unwrap();

        let tmp = tempfile::tempdir().unwrap();
        extract_tgz(&tgz, tmp.path()).unwrap();
        assert!(tmp.path().join("package.json").is_file());
        assert!(
            std::fs::symlink_metadata(tmp.path().join("link")).is_err(),
            "a symlink entry must not materialize"
        );
        assert!(
            std::fs::symlink_metadata(tmp.path().join("hard")).is_err(),
            "a hardlink entry must not materialize"
        );
    }

    #[test]
    fn gem_without_data_tar_gz_refuses() {
        let mut outer = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        outer
            .append_data(&mut header, "metadata.gz", &b"meta"[..])
            .unwrap();
        let gem_bytes = outer.into_inner().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_gem_data(&gem_bytes, tmp.path()).unwrap_err();
        assert_eq!(err, "the .gem carries no data.tar.gz");
    }

    #[test]
    fn gem_data_member_declaring_over_cap_refuses() {
        // A data.tar.gz header DECLARING more than the download cap refuses
        // before any attempt to read that much data (header-only craft — no
        // data follows, so a read attempt would error differently).
        let mut header = tar::Header::new_gnu();
        header.set_path("data.tar.gz").unwrap();
        header.set_size(MAX_DOWNLOAD_BYTES + 1);
        header.set_mode(0o644);
        header.set_cksum();
        let gem_bytes = header.as_bytes().to_vec();
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_gem_data(&gem_bytes, tmp.path()).unwrap_err();
        assert!(err.contains("size cap"), "{err}");
    }

    /// A gzipped tarball carrying one entry whose RAW header name is
    /// `evil` — the tar crate refuses to write a `..` path, so a hostile
    /// tarball's bytes have to be crafted.
    fn make_traversing_tgz(evil: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut header = tar::Header::new_gnu();
        {
            let name = &mut header.as_gnu_mut().unwrap().name;
            name[..evil.len()].copy_from_slice(evil.as_bytes());
        }
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &b"evil"[..]).unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    }

    /// A `.gem` wrapping `data`, as `fetch_gem` receives it.
    fn wrap_gem(data_tgz: &[u8]) -> Vec<u8> {
        let mut outer = tar::Builder::new(Vec::new());
        for (name, bytes) in [
            ("metadata.gz", b"meta".as_slice()),
            ("data.tar.gz", data_tgz),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            outer.append_data(&mut header, name, bytes).unwrap();
        }
        outer.into_inner().unwrap()
    }

    #[test]
    fn extractors_refuse_malformed_archives() {
        let big_content = vec![0x42u8; 4096];

        // ── tar.gz ──────────────────────────────────────────────────────
        let mut over_cap = tar::Header::new_gnu();
        over_cap.set_path("package/huge.bin").unwrap();
        over_cap.set_size(MAX_ENTRY_BYTES + 1);
        over_cap.set_mode(0o644);
        over_cap.set_cksum();
        let oversized_tgz = {
            use std::io::Write as _;
            let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            builder
                .get_mut()
                .write_all(&over_cap.as_bytes()[..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap()
        };
        let truncated_tgz = {
            let mut bytes = make_tgz(&[("package/a.txt", b"hello", false)]);
            bytes.truncate(bytes.len() / 2);
            bytes
        };
        for (label, bytes) in [
            (
                "tar traversal",
                make_traversing_tgz("package/../../evil.js"),
            ),
            ("tar oversized header", oversized_tgz),
            ("tar truncated", truncated_tgz),
        ] {
            let stage = tempfile::tempdir().unwrap();
            assert!(extract_tgz(&bytes, stage.path()).is_err(), "{label}");
        }

        // ── zip ─────────────────────────────────────────────────────────
        let mut lying_zip = make_zip(&[("a.bin", &big_content)]);
        patch_declared_uncompressed_size(&mut lying_zip, 1);
        let mut over_cap_zip = make_zip(&[("a.bin", &[0u8; 16])]);
        patch_declared_uncompressed_size(&mut over_cap_zip, (MAX_ENTRY_BYTES + 1) as u32);
        let truncated_zip = {
            let mut bytes = make_zip(&[("a.txt", b"hello")]);
            bytes.truncate(bytes.len() / 2);
            bytes
        };
        for (label, bytes, strip) in [
            ("zip traversal", make_zip(&[("../evil.txt", b"x")]), false),
            (
                "zip traversal after strip",
                make_zip(&[("pfx/../../up.txt", b"x")]),
                true,
            ),
            ("zip lying declared size", lying_zip, false),
            ("zip declared over cap", over_cap_zip, false),
            ("zip truncated", truncated_zip, false),
        ] {
            let stage = tempfile::tempdir().unwrap();
            assert!(extract_zip(&bytes, stage.path(), strip).is_err(), "{label}");
        }

        // ── module zip (prefix) ─────────────────────────────────────────
        let prefix = "github.com/x/y@v1.0.0/";
        let mut module_over_cap = make_module_zip(prefix, &[("big.bin", &[0u8; 16])]);
        patch_declared_uncompressed_size(&mut module_over_cap, (MAX_ENTRY_BYTES + 1) as u32);
        let mut module_lying = make_module_zip(prefix, &[("lie.bin", &big_content)]);
        patch_declared_uncompressed_size(&mut module_lying, 1);
        for (label, bytes) in [
            (
                "module zip outside prefix",
                make_zip(&[("other@v1/go.mod", b"module m\n")]),
            ),
            (
                "module zip interior traversal",
                make_module_zip(prefix, &[("../evil", b"x")]),
            ),
            ("module zip declared over cap", module_over_cap),
            ("module zip lying declared size", module_lying),
        ] {
            let stage = tempfile::tempdir().unwrap();
            assert!(
                extract_zip_with_prefix(&bytes, stage.path(), prefix).is_err(),
                "{label}"
            );
        }

        // ── .gem ────────────────────────────────────────────────────────
        let no_data = {
            let mut outer = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(4);
            header.set_mode(0o644);
            header.set_cksum();
            outer
                .append_data(&mut header, "metadata.gz", &b"meta"[..])
                .unwrap();
            outer.into_inner().unwrap()
        };
        let traversing = wrap_gem(&make_traversing_tgz("../evil.rb"));
        for (label, bytes) in [("gem without data", no_data), ("gem traversal", traversing)] {
            let stage = tempfile::tempdir().unwrap();
            assert!(extract_gem_data(&bytes, stage.path()).is_err(), "{label}");
        }
    }

    #[test]
    fn extractors_refuse_a_file_that_is_also_a_directory() {
        let tgz_file_first = make_tgz(&[
            ("package/package.json", b"{}", false),
            ("package/a", b"i am a file", false),
            ("package/a/b", b"i am under it", false),
        ]);
        let tgz_dir_first = make_tgz(&[
            ("package/package.json", b"{}", false),
            ("package/a/b", b"i am under it", false),
            ("package/a", b"i am a file", false),
        ]);
        let zip_file_first = make_zip(&[("a", b"i am a file"), ("a/b", b"i am under it")]);
        let zip_dir_first = make_zip(&[("a/b", b"i am under it"), ("a", b"i am a file")]);

        for (label, bytes) in [
            ("tgz file first", &tgz_file_first),
            ("tgz dir first", &tgz_dir_first),
        ] {
            let eager_at = tempfile::tempdir().unwrap();
            let eager = extract_tgz(bytes, eager_at.path()).unwrap_err();
            assert!(eager.contains("cannot create"), "{label}: {eager}");
        }
        for (label, bytes) in [
            ("zip file first", &zip_file_first),
            ("zip dir first", &zip_dir_first),
        ] {
            let eager_at = tempfile::tempdir().unwrap();
            let eager = extract_zip(bytes, eager_at.path(), /*strip_first=*/ false).unwrap_err();
            assert!(eager.contains("cannot create"), "{label}: {eager}");
        }

        // And the .gem and module-zip walks, which reach the same code.
        let gem = wrap_gem(&make_tgz(&[
            ("lib/a", b"i am a file", false),
            ("lib/a/b", b"i am under it", false),
        ]));
        let eager_at = tempfile::tempdir().unwrap();
        let eager = extract_gem_data(&gem, eager_at.path()).unwrap_err();
        assert!(eager.contains("cannot create"), "{eager}");

        let prefix = "github.com/x/y@v1.0.0/";
        let module = make_module_zip(prefix, &[("a", b"file"), ("a/b", b"under")]);
        let eager_at = tempfile::tempdir().unwrap();
        let eager = extract_zip_with_prefix(&module, eager_at.path(), prefix).unwrap_err();
        assert!(eager.contains("cannot create"), "{eager}");
    }

    #[test]
    fn extractors_preserve_package_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let tgz = make_tgz(&[
            ("package/package.json", b"{}", false),
            ("package/bin/cli.js", b"#!/usr/bin/env node\n", true),
        ]);
        let dest = tmp.path().join("tgz");
        extract_tgz(&tgz, &dest).unwrap();
        assert_eq!(std::fs::read(dest.join("package.json")).unwrap(), b"{}");
        assert_eq!(
            std::fs::read(dest.join("bin/cli.js")).unwrap(),
            b"#!/usr/bin/env node\n"
        );

        let nested = make_tgz(&[("package/composer.json/x", b"{}", false)]);
        let dest = tmp.path().join("nested");
        extract_tgz(&nested, &dest).unwrap();
        assert!(dest.join("composer.json").is_dir());
        assert_eq!(std::fs::read(dest.join("composer.json/x")).unwrap(), b"{}");

        let zip = make_zip(&[("pfx/composer.json", b"{}"), ("pfx/src/a.php", b"<?php")]);
        for strip in [false, true] {
            let dest = tmp.path().join(format!("zip-{strip}"));
            extract_zip(&zip, &dest, strip).unwrap();
            let root = if strip { dest } else { dest.join("pfx") };
            assert_eq!(std::fs::read(root.join("composer.json")).unwrap(), b"{}");
            assert_eq!(std::fs::read(root.join("src/a.php")).unwrap(), b"<?php");
        }

        let dest = tmp.path().join("gem");
        extract_gem_data(&wrap_gem(&make_tgz(&[("lib/a.rb", b"x", false)])), &dest).unwrap();
        assert_eq!(std::fs::read(dest.join("lib/a.rb")).unwrap(), b"x");
        let dest = tmp.path().join("module");
        let prefix = "github.com/x/y@v1.0.0/";
        extract_zip_with_prefix(
            &make_module_zip(prefix, &[("go.mod", b"module m")]),
            &dest,
            prefix,
        )
        .unwrap();
        assert_eq!(std::fs::read(dest.join("go.mod")).unwrap(), b"module m");

        let flat = make_zip(&[("root.txt", b"x"), ("./composer.json", b"{}")]);
        let dest = tmp.path().join("flat");
        extract_zip(&flat, &dest, false).unwrap();
        assert_eq!(std::fs::read(dest.join("composer.json")).unwrap(), b"{}");
        let dotted = make_tgz(&[("foo-1.0/./Cargo.toml", b"[package]", false)]);
        let dest = tmp.path().join("dotted");
        extract_tgz(&dotted, &dest).unwrap();
        assert_eq!(
            std::fs::read(dest.join("Cargo.toml")).unwrap(),
            b"[package]"
        );
    }

    /// A zip with a unix mode per entry, so the parallel walk's `fchmod`
    /// can be checked against what the archive declares.
    fn make_zip_with_modes(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        use std::io::Write as _;
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, bytes, mode) in files {
            writer
                .start_file(
                    name.to_string(),
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated)
                        .unix_permissions(*mode),
                )
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    /// Every member of a zip, read strictly in archive order with the mode
    /// the extractor gives it — the one-at-a-time oracle for the pool.
    fn in_order_members(archive: &[u8]) -> Vec<(String, Vec<u8>, u32)> {
        use std::io::Read as _;
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive)).unwrap();
        let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let mut out: Vec<(String, Vec<u8>, u32)> = Vec::new();
        for i in 0..zip.len() {
            let mut file = zip.by_index(i).unwrap();
            if file.is_dir() {
                continue;
            }
            let name = zip_entry::name(&file);
            // `tree_of` reads no mode off a non-Unix disk (it reports 0),
            // so the oracle expects none there either.
            let mode = if !cfg!(unix) {
                0
            } else if zip_entry::is_executable(&file) {
                0o755
            } else {
                0o644
            };
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            match seen.get(&name) {
                Some(&at) => out[at] = (name, bytes, mode),
                None => {
                    seen.insert(name.clone(), out.len());
                    out.push((name, bytes, mode));
                }
            }
        }
        out.sort();
        out
    }

    /// An archive big enough to run on the pool must land exactly what the
    /// one-at-a-time walk landed: every member, its bytes, and its mode.
    /// The in-memory reader — which walks entries strictly in order — is the
    /// oracle.
    #[test]
    fn parallel_zip_extraction_matches_the_in_order_reader() {
        // Past both pool thresholds (entries and declared bytes), so this
        // really does run on the pool.
        let payloads: Vec<(String, Vec<u8>, u32)> = (0..200)
            .map(|i| {
                (
                    format!("pkg/dir{}/file{i}.txt", i % 7),
                    format!("contents of {i}\n").repeat(4096).into_bytes(),
                    if i % 3 == 0 { 0o755 } else { 0o644 },
                )
            })
            .collect();
        let refs: Vec<(&str, &[u8], u32)> = payloads
            .iter()
            .map(|(n, b, m)| (n.as_str(), b.as_slice(), *m))
            .collect();
        let archive = make_zip_with_modes(&refs);

        let dest = tempfile::tempdir().unwrap();
        extract_zip(&archive, dest.path(), /*strip_first=*/ false).unwrap();

        assert_eq!(tree_of(dest.path()), in_order_members(&archive));
    }

    /// A repeated destination — two entries that strip down to the same
    /// name — must end up with the LAST one's bytes however many threads
    /// wrote it.
    #[test]
    fn parallel_zip_resolves_repeated_destinations_last_wins() {
        let mut files: Vec<(String, Vec<u8>)> = (0..100)
            .map(|i| (format!("a/pad{i}.txt"), vec![b'p'; 128 * 1024]))
            .collect();
        files.push(("a/dup.txt".to_string(), b"first".to_vec()));
        files.push(("b/dup.txt".to_string(), b"second".to_vec()));
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let archive = make_zip(&refs);
        let dest = tempfile::tempdir().unwrap();
        extract_zip(&archive, dest.path(), /*strip_first=*/ true).unwrap();
        assert_eq!(
            std::fs::read(dest.path().join("dup.txt")).unwrap(),
            b"second",
            "the last spelling of a repeated name wins, as an in-order extraction left it"
        );
    }

    /// Two entries that differ only by ASCII case are ONE file on a
    /// case-insensitive volume (APFS, NTFS), which `PathBuf` equality
    /// cannot see — so the pool would hand them to two threads, each
    /// writing the same inode from offset 0, and land a torn mix of the
    /// two. The in-order reader is the oracle here too: whatever the
    /// volume does with the pair, the result must be what writing them one
    /// at a time, in archive order, produced.
    #[test]
    fn parallel_zip_keeps_case_colliding_entries_in_order() {
        // The colliding pair sits a full chunk apart and the archive is
        // past both pool thresholds, so without the aliasing check these
        // are the FIRST work item of two different threads.
        let a = vec![b'A'; 3 * 1024 * 1024];
        let b = vec![b'B'; 3 * 1024 * 1024];
        let pad: Vec<Vec<u8>> = (0..78)
            .map(|i| format!("pad {i}\n").repeat(4096).into_bytes())
            .collect();
        let mut files: Vec<(String, &[u8])> = vec![("LICENSE".to_string(), a.as_slice())];
        for (i, p) in pad.iter().enumerate().take(ZIP_CHUNK - 1) {
            files.push((format!("pad/a{i}.txt"), p.as_slice()));
        }
        files.push(("license".to_string(), b.as_slice()));
        for (i, p) in pad.iter().enumerate().skip(ZIP_CHUNK - 1) {
            files.push((format!("pad/b{i}.txt"), p.as_slice()));
        }
        let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), *b)).collect();
        let archive = make_zip(&refs);
        assert!(files.len() >= ZIP_PARALLEL_MIN_ENTRIES);

        // Repeated: a torn write is a race, so one clean run proves little.
        for _ in 0..8 {
            let dest = tempfile::tempdir().unwrap();
            extract_zip(&archive, dest.path(), /*strip_first=*/ false).unwrap();
            let got = std::fs::read(dest.path().join("LICENSE")).unwrap();
            assert!(
                got == b || got == a,
                "a case-colliding pair was torn: {} of {} bytes are the first entry's",
                got.iter().filter(|byte| **byte == b'A').count(),
                got.len()
            );
            // …and on this volume, specifically what the one-at-a-time
            // walk left: whichever of the two the filesystem kept.
            let oracle = tempfile::tempdir().unwrap();
            for (name, bytes) in [("LICENSE", &a), ("license", &b)] {
                std::fs::write(oracle.path().join(name), bytes).unwrap();
            }
            assert_eq!(
                got,
                std::fs::read(oracle.path().join("LICENSE")).unwrap(),
                "the pair must land what writing it in archive order landed"
            );
        }
    }

    /// The same for two spellings one volume folds and another does not:
    /// the walk cannot know which, so it stops spreading the archive.
    #[test]
    fn a_zip_whose_destinations_may_alias_is_not_spread() {
        let plain = |names: &[&str]| {
            let mut files: Vec<(String, Vec<u8>)> = (0..ZIP_PARALLEL_MIN_ENTRIES)
                .map(|i| (format!("pad/p{i}.txt"), vec![b'p'; 128 * 1024]))
                .collect();
            files.extend(names.iter().map(|n| ((*n).to_string(), vec![b'x'; 8])));
            let refs: Vec<(&str, &[u8])> = files
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice()))
                .collect();
            make_zip(&refs)
        };
        let plan_for = |names: &[&str]| {
            let archive = plain(names);
            let dest = tempfile::tempdir().unwrap();
            let plan = plan_zip(&archive, dest.path(), /*strip_first=*/ false, None).unwrap();
            (plan, dest)
        };
        for (label, names, spread) in [
            ("distinct names", vec!["one.txt", "two.txt"], true),
            ("ascii case twins", vec!["Read.md", "read.md"], false),
            ("a non-ascii name", vec!["café.txt"], false),
            ("a file that is also a dir", vec!["d", "d/inner"], false),
        ] {
            let (plan, _dest) = plan_for(&names);
            assert_eq!(!plan.in_order, spread, "{label}");
        }
        // A `./`-spelled twin is the same destination, not an aliasing one:
        // the repeated-name rule drops the earlier spelling, so what is
        // left is independent and the pool may still spread it.
        let (plan, _dest) = plan_for(&["x.txt", "./x.txt"]);
        assert!(!plan.in_order);
        assert_eq!(
            plan.entries.iter().filter(|e| e.target.is_some()).count(),
            ZIP_PARALLEL_MIN_ENTRIES + 1,
            "only one spelling of the repeated name is written"
        );
    }

    /// A refusal deep in a pool-sized archive still reads as the one the
    /// one-at-a-time walk raised at that entry.
    #[test]
    fn parallel_zip_reports_a_late_refusal_verbatim() {
        let mut files: Vec<(String, Vec<u8>)> = (0..80)
            .map(|i| (format!("pkg/ok{i}.txt"), vec![b'x'; 128 * 1024]))
            .collect();
        files.push(("../evil.txt".to_string(), b"evil".to_vec()));
        files.extend((0..80).map(|i| (format!("pkg/after{i}.txt"), vec![b'y'; 128 * 1024])));
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let archive = make_zip(&refs);
        let dest = tempfile::tempdir().unwrap();
        let err = extract_zip(&archive, dest.path(), /*strip_first=*/ false).unwrap_err();
        assert_eq!(
            err,
            "zip entry `../evil.txt` escapes the extraction dir — refusing the artifact"
        );
        assert!(
            !dest.path().join("pkg/after0.txt").exists(),
            "the walk stopped at the refusal; nothing past it is planned"
        );
    }

    /// Every file under `root`, relative, with its bytes and unix mode.
    fn tree_of(root: &Path) -> Vec<(String, Vec<u8>, u32)> {
        let mut out: Vec<(String, Vec<u8>, u32)> = walkdir::WalkDir::new(root)
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .map(|e| {
                let rel = e
                    .path()
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = std::fs::read(e.path()).unwrap();
                #[cfg(unix)]
                let mode = {
                    use walkdir::os::unix::PermissionsExt as _;
                    e.metadata().unwrap().permissions().mode() & 0o777
                };
                #[cfg(not(unix))]
                let mode = 0;
                (rel, bytes, mode)
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn verify_go_h1_accepts_matching_dirhash() {
        // The SUCCESS path is the golang service-download content verifier —
        // a round-trip against the module's own hasher must pass, and a
        // foreign h1 must name the mismatch.
        let zip_bytes = make_module_zip("m@v1/", &[("go.mod", b"module m\n")]);
        let h1 = go_h1_of_zip(&zip_bytes).unwrap();
        verify_go_h1(&zip_bytes, &h1).expect("a matching dirhash must verify");
        let err = verify_go_h1(
            &zip_bytes,
            "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .unwrap_err();
        assert!(err.contains("mismatch"), "{err}");
    }

    #[test]
    fn artifact_matches_integrity_contract() {
        // The repair-path / service-path whole-artifact verifier.
        // Foreign berry cacheKey: refused without attempting the rebuild.
        let err = artifact_matches_integrity(
            b"x",
            "pkg",
            &LockIntegrity::BerryChecksum(format!("8/{}", "0".repeat(128))),
        )
        .unwrap_err();
        assert!(err.contains("cannot verify tarball bytes"), "{err}");

        // 10c0: the cache-zip rebuild round-trips, and a tampered checksum
        // names the mismatch.
        let tgz = make_tgz(&[("package/package.json", br#"{"name":"left-pad"}"#, false)]);
        let err = artifact_matches_integrity(
            &tgz,
            "left-pad",
            &LockIntegrity::BerryChecksum(format!("10c0/{}", "0".repeat(128))),
        )
        .unwrap_err();
        assert!(err.contains("cannot verify tarball bytes"), "{err}");

        // GoH1 has a dedicated fetch-path verifier; None is reachable from a
        // repair against an npm-era lock recording no integrity. Both refuse.
        let err = artifact_matches_integrity(b"x", "pkg", &LockIntegrity::GoH1("h1:x".into()))
            .unwrap_err();
        assert!(err.contains("dedicated ecosystem fetcher"), "{err}");
        let err = artifact_matches_integrity(b"x", "pkg", &LockIntegrity::None).unwrap_err();
        assert!(err.contains("no integrity recorded"), "{err}");

        // …and the in-module verifier pins both as the Unverifiable KIND.
        match verify_integrity(b"x", &LockIntegrity::GoH1("h1:x".into())) {
            Err(FetchError::Unverifiable(_)) => {}
            other => panic!("GoH1 must be Unverifiable in verify_integrity, got {other:?}"),
        }
        match verify_integrity(b"x", &LockIntegrity::None) {
            Err(FetchError::Unverifiable(_)) => {}
            other => panic!("None must be Unverifiable in verify_integrity, got {other:?}"),
        }
    }

    #[test]
    fn sri_dashless_tokens_skip_and_sha256_verifies() {
        let bytes = b"hello";
        let b64 = base64::engine::general_purpose::STANDARD;
        // A dash-less token is skipped, not fatal — the usable hash beside
        // it still verifies.
        assert!(
            verify_sri(bytes, &format!("notanalgo {}", sri_of(bytes))).is_ok(),
            "a dash-less token must not poison the SRI string"
        );
        // sha256-strongest SRI: the sha256 digest arm actually computes and
        // compares — pass on the right digest, refuse on a wrong one.
        let good = b64.encode(Sha256::digest(bytes));
        assert!(verify_sri(bytes, &format!("sha256-{good}")).is_ok());
        let wrong = b64.encode(Sha256::digest(b"other"));
        let err = verify_sri(bytes, &format!("sha256-{wrong}")).unwrap_err();
        assert!(err.contains("sha256"), "{err}");
    }

    /// The client for bytes that are built or installed makes no request to
    /// a plain-http host that is not this machine, and follows no redirect
    /// to one. A loopback registry (a local mirror, the hermetic tests) is
    /// served, redirects between its own URLs included, up to the one hop
    /// limit; and the URL that is fetched is the one that was judged,
    /// however its scheme is written.
    ///
    /// Every URL here names this machine, the refused ones too (`0.0.0.0`
    /// is no loopback address to the rule, and no packet for it leaves the
    /// host): the test stays off the network even if the rule broke.
    #[tokio::test]
    async fn the_secure_client_talks_https_or_loopback_only() {
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};
        const ELSEWHERE: &str = "http://0.0.0.0:9";
        let server = MockServer::start().await;
        let serve = |from: &'static str, response: ResponseTemplate| {
            Mock::given(method("GET"))
                .and(path(from))
                .respond_with(response)
                .mount(&server)
        };
        serve(
            "/gems/a-1.gem",
            ResponseTemplate::new(200).set_body_bytes(b"the gem".to_vec()),
        )
        .await;
        serve(
            "/moved/a-1.gem",
            ResponseTemplate::new(302).insert_header("location", "/gems/a-1.gem"),
        )
        .await;
        serve(
            "/away/a-1.gem",
            ResponseTemplate::new(302)
                .insert_header("location", format!("{ELSEWHERE}/gems/a-1.gem").as_str()),
        )
        .await;
        // `/chain/<n>/<i>`: redirect `i` of `n`, the last of which leads to
        // the gem.
        Mock::given(method("GET"))
            .and(path_regex(r"^/chain/\d+/\d+$"))
            .respond_with(|request: &Request| {
                let numbers: Vec<usize> = request
                    .url
                    .path()
                    .split('/')
                    .filter_map(|part| part.parse().ok())
                    .collect();
                let (hops, at) = (numbers[0], numbers[1]);
                let next = if at < hops {
                    format!("/chain/{hops}/{}", at + 1)
                } else {
                    "/gems/a-1.gem".to_string()
                };
                ResponseTemplate::new(302).insert_header("location", next.as_str())
            })
            .mount(&server)
            .await;
        let client = SecureRegistryClient::new();
        let base = server.uri();
        assert!(base.starts_with("http://127.0.0.1:"), "{base}");

        let shouted = base.replace("http://", "HTTP://");
        for served in [
            format!("{base}/gems/a-1.gem"),
            format!("{base}/moved/a-1.gem"),
            // The scheme in capitals: the same URL to the gate and the fetch.
            format!("{shouted}/gems/a-1.gem"),
            // Ten redirects, the limit: `/chain/10/1` … `/chain/10/10`, then
            // the gem.
            format!("{base}/chain/10/1"),
        ] {
            assert_eq!(
                client.download(&served).await.unwrap(),
                b"the gem",
                "{served}"
            );
        }
        let why = client
            .download(&format!("{base}/chain/11/1"))
            .await
            .unwrap_err();
        assert!(why.contains("too many redirects"), "{why}");
        let why = client
            .download(&format!("{base}/away/a-1.gem"))
            .await
            .unwrap_err();
        assert!(
            why.contains("refusing a redirect") && why.contains("0.0.0.0"),
            "{why}"
        );

        // Refused before any request.
        let asked_before = server.received_requests().await.unwrap().len();
        for url in [
            format!("{ELSEWHERE}/gems/a-1.gem"),
            "http://user:hunter2@0.0.0.0:9/gems/a-1.gem".to_string(),
            "ftp://127.0.0.1/gems/a-1.gem".to_string(),
            base.replace("http://", ""),
        ] {
            let why = client.download(&url).await.unwrap_err();
            assert!(
                why.contains("no request is made") && why.contains("is not an https URL"),
                "{why}"
            );
            assert!(!why.contains("hunter2"), "{why}");
        }
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            asked_before
        );
    }

    /// Every `download` error quotes its URL redacted: a refused scheme, an
    /// HTTP error status and a transport failure (reqwest's own text).
    #[tokio::test]
    async fn download_errors_never_carry_a_credential() {
        const UUID: &str = "7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let served = server.uri().replace("http://", "http://u:pw@");
        // A port nothing listens on: the connect fails.
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        for url in [
            format!("ftp://u:pw@h.example/patch/npm/a/1.0.0/GRANTTOKEN/{UUID}/a.tgz"),
            format!("{served}/patch/npm/a/1.0.0/GRANTTOKEN/{UUID}/a.tgz?token=QSECRET"),
            format!("http://u:pw@{dead}/patch/npm/a/1.0.0/GRANTTOKEN/{UUID}/a.tgz"),
            // A secret value that holds a `)`, which ends a URL in text.
            format!("ftp://h.example/patch/npm/a/1.0.0/GRANTTOKEN/{UUID}/a.tgz?token=ab)QSECRET"),
            format!("{served}/patch/npm/a/1.0.0/GRANTTOKEN/{UUID}/a.tgz?token=ab)QSECRET"),
            format!("http://{dead}/patch/npm/a/1.0.0/GRANTTOKEN/{UUID}/a.tgz?token=ab)QSECRET"),
        ] {
            let err = download(&build_registry_client(), &url).await.unwrap_err();
            for needle in ["GRANTTOKEN", "u:pw", "QSECRET"] {
                assert!(!err.contains(needle), "{needle} in {err}");
            }
            assert!(
                err.contains(UUID),
                "the error still names the artifact: {err}"
            );
        }
    }

    #[tokio::test]
    async fn download_refuses_lying_content_length() {
        // wiremock cannot send a mismatched Content-Length, so script a raw
        // socket: a 256 GiB header with no body must refuse on the DECLARED
        // size, before any body read or allocation.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await; // request head
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 274877906944\r\n\
                      Connection: close\r\n\r\n",
                )
                .await;
            // Hold the socket until the client gives up on its own.
            let mut sink = [0u8; 16];
            let _ = sock.read(&mut sink).await;
        });

        let err = download(&build_registry_client(), &format!("http://{addr}/x.tgz"))
            .await
            .unwrap_err();
        assert!(
            err.contains("274877906944") && err.contains("cap"),
            "the refusal must fire on the declared Content-Length: {err}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn download_caps_streamed_bytes_without_content_length() {
        // With NO Content-Length (chunked encoding) the declared-size check
        // never runs — the streamed-bytes cap is the only guard against a
        // lying/absent-length server, so it must fire after ~128 MB.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await; // request head
            if sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            // Stream zeros until the client hits its cap and drops the
            // connection (our write then errors — the loop's exit).
            let chunk = vec![0u8; 1024 * 1024];
            let head = format!("{:x}\r\n", chunk.len());
            loop {
                if sock.write_all(head.as_bytes()).await.is_err()
                    || sock.write_all(&chunk).await.is_err()
                    || sock.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
        });

        let err = download(&build_registry_client(), &format!("http://{addr}/big.tgz"))
            .await
            .unwrap_err();
        assert!(
            err.contains("exceeded") && err.contains("cap"),
            "the stream cap must fire without a Content-Length: {err}"
        );
        server.abort();
    }

    /// Serves one GET per accepted connection: a 200 head declaring
    /// `chunks × 1 KiB`, then each 1 KiB chunk after its `gaps` delay.
    async fn paced_server(
        gaps: Vec<std::time::Duration>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let gaps = gaps.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await; // request head
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gaps.len() * 1024
                    );
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for gap in gaps {
                        tokio::time::sleep(gap).await;
                        if sock.write_all(&[b'x'; 1024]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, server)
    }

    /// Every registry client: hosted upstream restore's
    /// `build_registry_client` + `download`, and vendored Maven's
    /// `fetch_registry_bytes` (which sends Maven's own user agent).
    async fn fetch_through_every_registry_client(url: &str) -> Vec<Result<Vec<u8>, String>> {
        vec![
            download(&build_registry_client(), url).await,
            crate::vendor::maven_repo::fetch_registry_bytes(url, MAX_DOWNLOAD_BYTES).await,
        ]
    }

    const SHORT_BOUNDS: ApiTimeouts = ApiTimeouts {
        connect: std::time::Duration::from_secs(2),
        read: std::time::Duration::from_millis(400),
    };

    #[tokio::test]
    async fn registry_clients_have_no_total_deadline() {
        // #872: the registry clients set a 60 s whole-request deadline, so
        // a slow but steady download was aborted mid-body. Under the shared
        // `ApiTimeouts` policy only silence counts: a body that trickles
        // for 4× the (shortened) idle bound, never pausing that long,
        // arrives whole through every registry client.
        let _bounds = test_timeouts::set(SHORT_BOUNDS);
        let gaps = vec![std::time::Duration::from_millis(100); 16];
        let (addr, server) = paced_server(gaps).await;
        let url = format!("http://{addr}/slow.tgz");
        for got in fetch_through_every_registry_client(&url).await {
            assert_eq!(
                got.expect("a progressing body must not time out").len(),
                16 * 1024
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn registry_clients_fail_a_body_that_stalls_past_the_idle_bound() {
        // A connection that goes silent mid-body fails at the idle bound
        // instead of holding the run until the server resumes (here 5 s
        // later; on `main` both clients waited it out and succeeded).
        let _bounds = test_timeouts::set(SHORT_BOUNDS);
        let mut gaps = vec![std::time::Duration::ZERO; 4];
        gaps.push(std::time::Duration::from_secs(5));
        let (addr, server) = paced_server(gaps).await;
        let url = format!("http://{addr}/stall.tgz");
        let started = std::time::Instant::now();
        for got in fetch_through_every_registry_client(&url).await {
            let err = got.expect_err("a stalled body must fail at the idle bound");
            assert!(err.contains("error reading"), "{err}");
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(4),
            "both fetches must give up at the idle bound, took {:?}",
            started.elapsed()
        );
        server.abort();
    }

    #[test]
    fn total_decompressed_cap_fails_closed_across_zip_extractors() {
        // The per-entry actual-bytes guards mean only HONEST content reaches
        // the total cap: four entries of exactly the entry cap land the
        // running total exactly ON the total cap, which every extractor
        // takes, and a fifth 1-byte entry pushes past it. Run against small
        // caps (64 KiB an entry, 256 KiB in all): at the real ones, where
        // an entry may be as large as the whole, this was a gigabyte of
        // zeros deflated once and inflated by each extractor.
        use std::io::Write as _;
        let zip_of = |tip: bool| {
            let zeros = vec![0u8; SMALL_CAPS.entry_bytes as usize];
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            let mut names: Vec<String> = (0..4).map(|i| format!("m@v1/z{i}.bin")).collect();
            if tip {
                names.push("m@v1/tip.bin".to_string());
            }
            for name in names {
                let content = if name.ends_with("tip.bin") {
                    &b"x"[..]
                } else {
                    &zeros[..]
                };
                writer
                    .start_file(
                        name,
                        zip::write::SimpleFileOptions::default()
                            .compression_method(zip::CompressionMethod::Deflated),
                    )
                    .unwrap();
                writer.write_all(content).unwrap();
            }
            writer.finish().unwrap().into_inner()
        };
        with_caps(SMALL_CAPS, || {
            // Exactly at the cap: every extractor takes it.
            let at_the_cap = zip_of(false);
            let tmp = tempfile::tempdir().unwrap();
            extract_zip(&at_the_cap, tmp.path(), /*strip_first=*/ false).unwrap();
            let tmp = tempfile::tempdir().unwrap();
            extract_zip_with_prefix(&at_the_cap, tmp.path(), "m@v1/").unwrap();
            go_h1_of_zip(&at_the_cap).unwrap();

            // One byte past it.
            let bytes = zip_of(true);
            let tmp = tempfile::tempdir().unwrap();
            let err = extract_zip(&bytes, tmp.path(), /*strip_first=*/ false).unwrap_err();
            assert!(err.contains("decompresses past"), "{err}");
            let tmp = tempfile::tempdir().unwrap();
            let err = extract_zip_with_prefix(&bytes, tmp.path(), "m@v1/").unwrap_err();
            assert!(err.contains("decompresses past"), "{err}");
            // The dirhash pre-pass counts ACTUAL decompressed bytes, in memory.
            let err = go_h1_of_zip(&bytes).unwrap_err();
            assert!(err.contains("decompresses past"), "{err}");
        });
    }
}
