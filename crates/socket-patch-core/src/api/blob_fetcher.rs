use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::api::client::{ApiClient, ApiError, BinaryBody};
use crate::hash::git_sha256::{compute_git_sha256_from_bytes, compute_git_sha256_from_std_reader};
use crate::manifest::operations::{get_after_hash_blobs, get_before_hash_blobs};
use crate::manifest::schema::PatchManifest;
use crate::patch::apply::is_valid_blob_hash;
use crate::utils::fs::run_blocking;

/// Result of fetching a single blob.
#[derive(Debug, Clone)]
pub struct BlobFetchResult {
    pub hash: String,
    pub success: bool,
    pub error: Option<String>,
}

/// Aggregate result of a blob-fetch operation.
#[derive(Debug, Clone, Default)]
pub struct FetchMissingBlobsResult {
    pub total: usize,
    pub downloaded: usize,
    pub failed: usize,
    pub skipped: usize,
    pub results: Vec<BlobFetchResult>,
}

/// Progress callback signature.
///
/// Called with `(hash, one_based_index, total)` for each blob.
pub type OnProgress = Box<dyn Fn(&str, usize, usize) + Send + Sync>;

/// Determine which `afterHash` blobs referenced in the manifest are
/// missing from disk.
///
/// Only checks `afterHash` blobs because those are the patched file
/// contents needed for applying patches. `beforeHash` blobs are
/// downloaded on-demand during rollback.
pub async fn get_missing_blobs(manifest: &PatchManifest, blobs_path: &Path) -> HashSet<String> {
    missing_from_cache(get_after_hash_blobs(manifest), blobs_path).await
}

/// The original blobs missing from the cache. Rollback fetches only
/// those that an installed copy still needs.
pub async fn get_missing_before_blobs(
    manifest: &PatchManifest,
    blobs_path: &Path,
) -> HashSet<String> {
    missing_from_cache(get_before_hash_blobs(manifest), blobs_path).await
}

async fn missing_from_cache(hashes: HashSet<String>, blobs_path: &Path) -> HashSet<String> {
    // Resolve only blob names. The reader still verifies their contents.
    filter_hashes(hashes, blobs_path, |dir, hash| {
        !is_valid_blob_hash(hash) || std::fs::metadata(dir.join(hash)).is_err()
    })
    .await
}

/// Check the distinct hashes serially in one blocking task. The predicate
/// decides whether to resolve the name and how to handle links.
async fn filter_hashes(
    hashes: HashSet<String>,
    blobs_path: &Path,
    keep: impl Fn(&Path, &str) -> bool + Send + 'static,
) -> HashSet<String> {
    if hashes.is_empty() {
        return hashes;
    }
    let dir = blobs_path.to_path_buf();
    run_blocking(move || hashes.into_iter().filter(|hash| keep(&dir, hash)).collect()).await
}

/// The cached blobs `manifest` references (`afterHash` and `beforeHash`)
/// that are on disk but no longer hash to their git-sha256 name: truncated,
/// rewritten by a line-ending-converting checkout (`core.autocrlf`), or
/// unreadable. [`get_missing_blobs`] only tests for presence, so such an
/// entry is trusted until `apply` or `rollback` refuses its bytes, on every
/// run.
///
/// Hashes every present blob, so this is `repair`'s check: the apply path
/// verifies a blob only when it is about to write its bytes.
pub async fn get_corrupt_blobs(manifest: &PatchManifest, blobs_path: &Path) -> HashSet<String> {
    let mut referenced = get_after_hash_blobs(manifest);
    referenced.extend(get_before_hash_blobs(manifest));
    filter_hashes(referenced, blobs_path, |dir, hash| {
        // Validate the manifest name before joining it to the directory.
        if !is_valid_blob_hash(hash) {
            return false;
        }
        // Report missing entries separately. Ignore links and special
        // files even when their targets would fail the hash check.
        let path = dir.join(hash);
        std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file())
            && !crate::patch::file_hash::compute_file_git_sha256_sync(&path)
                .is_ok_and(|actual| blob_hash_matches(hash, &actual))
    })
    .await
}

/// Whether the file at `path` holds the blob `hash` names: a regular file
/// whose bytes hash to that git-sha256. An unreadable file does not.
///
/// The sweep asks this of files in a directory the user owns, so the open
/// is the FIFO-safe one: a pipe swapped in after the caller's `lstat`
/// fails fast instead of blocking the run, and the size is read off the
/// handle that is hashed.
pub(crate) async fn blob_file_is_intact(path: &Path, hash: &str) -> bool {
    crate::patch::file_hash::compute_file_git_sha256(path)
        .await
        .is_ok_and(|actual| blob_hash_matches(hash, &actual))
}

/// The `.socket/` folder an older commit layout kept patch blobs in. Some
/// projects still have their patch's files committed there by an
/// integration, and nothing under `.socket/blobs/`. The CLI writes only
/// `blobs/`; this folder is read as a fallback and never written.
pub const LEGACY_BLOBS_DIR: &str = "blob";

/// The bytes of blob `hash` as the legacy folder `legacy_dir`
/// (`.socket/blob/`) holds them, or `None` when it has no usable entry.
///
/// Usable means what [`crate::patch::apply`] asks of a `.socket/blobs/`
/// entry, checked before a byte is trusted: `hash` is a blob hash (never a
/// path), neither the folder nor the entry is a link (lstat, so a planted
/// link cannot carry the read out of `.socket/`), the entry is a regular
/// file, and its bytes hash to the git-sha256 it is named for. The bytes
/// returned are the ones that were hashed, so a caller that stores them
/// stores verified content. Anything else is `None`, and the caller falls
/// back to what it did before this folder was read (a download).
pub async fn read_legacy_blob(legacy_dir: &Path, hash: &str) -> Option<Vec<u8>> {
    let dir = legacy_dir.to_path_buf();
    let hash = hash.to_owned();
    run_blocking(move || read_legacy_blob_sync(&dir, &hash)).await
}

fn read_legacy_blob_sync(legacy_dir: &Path, hash: &str) -> Option<Vec<u8>> {
    if !is_valid_blob_hash(hash) {
        return None;
    }
    let entry = legacy_dir.join(hash);
    let root = legacy_dir.parent().unwrap_or(legacy_dir);
    // Fail closed on a level that cannot be probed, as on a linked one.
    if !matches!(
        crate::utils::containment::try_linked_level(root, &entry),
        Ok(None)
    ) {
        return None;
    }
    let bytes = crate::patch::apply::read_blob_entry_sync(&entry).ok()?;
    blob_hash_matches(hash, &compute_git_sha256_from_bytes(&bytes)).then_some(bytes)
}

/// Split missing cache entries into those still needed and the verified
/// bytes available to `apply` in the legacy folder. Keep the checked bytes
/// so the offline gate and the writer agree, even if the folder changes.
pub async fn resolve_legacy_blobs(
    mut missing: HashSet<String>,
    legacy_dir: &Path,
) -> (HashSet<String>, HashMap<String, Vec<u8>>) {
    if missing.is_empty() || !legacy_dir_exists(legacy_dir).await {
        return (missing, HashMap::new());
    }
    let dir = legacy_dir.to_path_buf();
    run_blocking(move || {
        let mut found = HashMap::new();
        missing.retain(|hash| {
            let Some(bytes) = read_legacy_blob_sync(&dir, hash) else {
                return true;
            };
            found.insert(hash.clone(), bytes);
            false
        });
        (missing, found)
    })
    .await
}

/// Copy each blob of `hashes` that the legacy folder holds
/// ([`read_legacy_blob`]) into `blobs_dir`, through the one verified
/// writer ([`store_verified_blob`]): an entry that is missing is created,
/// one that is corrupt is replaced whole, one that already verifies is
/// left alone. Returns the hashes `blobs_dir` now holds because of it, in
/// the order given. A blob the legacy folder does not hold, or that could
/// not be written, is left out: the caller downloads it as before.
///
/// One `lstat` when the legacy folder does not exist, which is every
/// project that never had one.
pub async fn restore_from_legacy_dir(
    hashes: &[String],
    legacy_dir: &Path,
    blobs_dir: &Path,
) -> Vec<String> {
    if !legacy_dir_exists(legacy_dir).await {
        return Vec::new();
    }
    let mut restored = Vec::new();
    for hash in hashes {
        let Some(bytes) = read_legacy_blob(legacy_dir, hash).await else {
            continue;
        };
        if store_verified_blob(blobs_dir, hash, &bytes).await.is_ok() {
            restored.push(hash.clone());
        }
    }
    restored
}

/// Intact blobs in the legacy folder, in the order given. This checks
/// the source only. See [`preview_legacy_restore`] for a repair preview.
pub async fn legacy_blobs_available(hashes: &[String], legacy_dir: &Path) -> Vec<String> {
    filter_legacy_blobs(hashes.into(), legacy_dir, None).await
}

/// Check the legacy source, cache directory and destination's link policy
/// without writing. A real copy can still fail, for example if the disk is full.
pub async fn preview_legacy_restore(
    hashes: Vec<String>,
    legacy_dir: &Path,
    blobs_dir: &Path,
) -> Vec<String> {
    filter_legacy_blobs(hashes.into(), legacy_dir, Some(blobs_dir)).await
}

// Reuse the repair command's owned list in the blocking task.
async fn filter_legacy_blobs(
    hashes: std::borrow::Cow<'_, [String]>,
    legacy_dir: &Path,
    blobs_dir: Option<&Path>,
) -> Vec<String> {
    if hashes.is_empty() || !legacy_dir_exists(legacy_dir).await {
        return Vec::new();
    }
    let dir = legacy_dir.to_path_buf();
    let dest = blobs_dir.map(Path::to_path_buf);
    let mut available = hashes.into_owned();
    run_blocking(move || {
        if let Some(dir) = &dest {
            if crate::utils::containment::ensure_dir_or_absent(dir).is_err() {
                return Vec::new();
            }
        }
        available.retain(|hash| {
            read_legacy_blob_sync(&dir, hash).is_some()
                && dest
                    .as_ref()
                    .is_none_or(|dir| guard_cache_entry(&dir.join(hash)).is_ok())
        });
        available
    })
    .await
}

/// Whether `legacy_dir` is a real directory (lstat: a link is not).
pub async fn legacy_dir_exists(legacy_dir: &Path) -> bool {
    tokio::fs::symlink_metadata(legacy_dir)
        .await
        .is_ok_and(|meta| meta.is_dir())
}

/// Download all missing `afterHash` blobs referenced in the manifest.
/// `on_progress` is called before each download with
/// `(hash, 1-based index, total)`.
pub async fn fetch_missing_blobs(
    manifest: &PatchManifest,
    blobs_path: &Path,
    client: &ApiClient,
    on_progress: Option<&OnProgress>,
) -> FetchMissingBlobsResult {
    let missing = get_missing_blobs(manifest, blobs_path).await;

    if missing.is_empty() {
        return FetchMissingBlobsResult::default();
    }

    // `blobs_path` is created by the first successful write
    // (`stream_cache_entry_atomic`), never up front: a fetch that lands
    // nothing leaves no `.socket/blobs/` husk behind.
    let hashes: Vec<String> = missing.into_iter().collect();
    download_entries(&hashes, blobs_path, client, on_progress).await
}

/// Download the blobs `hashes` whether or not an entry is already on disk:
/// each download is staged, verified against its name and renamed over the
/// entry, so a corrupt one ([`get_corrupt_blobs`]) is replaced whole and a
/// failed download leaves it as it was.
pub async fn fetch_blobs_replacing(
    hashes: &[String],
    blobs_path: &Path,
    client: &ApiClient,
    on_progress: Option<&OnProgress>,
) -> FetchMissingBlobsResult {
    if hashes.is_empty() {
        return FetchMissingBlobsResult::default();
    }
    download_entries(hashes, blobs_path, client, on_progress).await
}

/// Download the blobs `hashes` (rollback's `beforeHash` set). Blobs that
/// already exist on disk are counted in `skipped`.
pub async fn fetch_blobs_by_hash(
    hashes: &HashSet<String>,
    blobs_path: &Path,
    client: &ApiClient,
    on_progress: Option<&OnProgress>,
) -> FetchMissingBlobsResult {
    if hashes.is_empty() {
        return FetchMissingBlobsResult::default();
    }

    let mut to_download: Vec<String> = Vec::new();
    let mut skipped: usize = 0;
    let mut results: Vec<BlobFetchResult> = Vec::new();

    for hash in hashes {
        if is_valid_blob_hash(hash) && tokio::fs::metadata(blobs_path.join(hash)).await.is_ok() {
            skipped += 1;
            results.push(BlobFetchResult {
                hash: hash.clone(),
                success: true,
                error: None,
            });
        } else {
            to_download.push(hash.clone());
        }
    }

    if to_download.is_empty() {
        return FetchMissingBlobsResult {
            total: hashes.len(),
            downloaded: 0,
            failed: 0,
            skipped,
            results,
        };
    }

    let download_result = download_entries(&to_download, blobs_path, client, on_progress).await;
    results.extend(download_result.results);

    FetchMissingBlobsResult {
        total: hashes.len(),
        downloaded: download_result.downloaded,
        failed: download_result.failed,
        skipped,
        results,
    }
}

/// What kind of artifact a fetch or cleanup result counts, for human
/// output: the singular/plural noun and whether ids are long enough to be
/// worth abbreviating (64-hex blob hashes are; patch UUIDs are the lookup
/// key a user greps for, so they print in full).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactNoun {
    pub one: &'static str,
    pub many: &'static str,
    pub abbreviate_ids: bool,
}

impl ArtifactNoun {
    /// `"1 blob"` / `"2 blobs"` / `"0 blobs"`.
    pub fn count(&self, n: usize) -> String {
        format!("{n} {}", if n == 1 { self.one } else { self.many })
    }

    /// An id as listed under a result: abbreviated to 12 characters plus
    /// `...` only when that actually shortens it. Counts characters, not
    /// bytes: ids are unvalidated manifest strings, and a byte slice
    /// panics when index 12 lands inside a multibyte char.
    pub fn display_id(&self, id: &str) -> String {
        const SHORT: usize = 12;
        if self.abbreviate_ids && id.chars().count() > SHORT {
            format!("{}...", id.chars().take(SHORT).collect::<String>())
        } else {
            id.to_string()
        }
    }
}

/// Per-file content blobs (`.socket/blobs/<hash>`).
pub const BLOB: ArtifactNoun = ArtifactNoun {
    one: "blob",
    many: "blobs",
    abbreviate_ids: true,
};

/// Legacy per-patch diff archives (`.socket/diffs/<uuid>.tar.gz`). v5
/// removed the diff download path, so nothing writes or reads them any
/// more; only the cleanup sweeps name them.
pub const DIFF_ARCHIVE: ArtifactNoun = ArtifactNoun {
    one: "diff archive",
    many: "diff archives",
    abbreviate_ids: false,
};

/// Legacy per-patch package archives (`.socket/packages/<uuid>.tar.gz`),
/// which nothing writes or reads any more; only the cleanup sweeps name them.
pub const PACKAGE_ARCHIVE: ArtifactNoun = ArtifactNoun {
    one: "package archive",
    many: "package archives",
    abbreviate_ids: false,
};

/// How many failures a fetch result lists before "... and N more".
const MAX_LISTED_FAILURES: usize = 5;

/// Format a blob [`FetchMissingBlobsResult`] for humans: the success
/// counts first, then the failures sorted by hash (the result's order comes
/// from a `HashSet`), at most five listed.
pub fn format_fetch_result(result: &FetchMissingBlobsResult) -> String {
    let mut lines = format_fetch_successes(result, BLOB);
    lines.extend(format_fetch_failures(result, BLOB));
    if lines.is_empty() {
        return "All blobs are present locally.".to_string();
    }
    lines.join("\n")
}

/// The success half of [`format_fetch_result`] ("Downloaded 2 blobs",
/// "1 blob already present locally"), for callers that route failures to
/// a different stream. Empty when nothing succeeded.
pub fn format_fetch_successes(result: &FetchMissingBlobsResult, noun: ArtifactNoun) -> Vec<String> {
    let mut lines = Vec::new();
    if result.downloaded > 0 {
        lines.push(format!("Downloaded {}", noun.count(result.downloaded)));
    }
    if result.skipped > 0 {
        lines.push(format!(
            "{} already present locally",
            noun.count(result.skipped)
        ));
    }
    lines
}

/// The failure half of [`format_fetch_result`]: a "Failed to download
/// N <noun>s" header and up to five `  - <id>: <error>` lines, sorted by
/// id. Empty when nothing failed.
pub fn format_fetch_failures(result: &FetchMissingBlobsResult, noun: ArtifactNoun) -> Vec<String> {
    if result.failed == 0 {
        return Vec::new();
    }
    let mut lines = vec![format!("Failed to download {}", noun.count(result.failed))];
    let mut failed: Vec<&BlobFetchResult> = result.results.iter().filter(|r| !r.success).collect();
    failed.sort_by(|a, b| a.hash.cmp(&b.hash));
    for r in failed.iter().take(MAX_LISTED_FAILURES) {
        let err = r.error.as_deref().unwrap_or("unknown error");
        lines.push(format!(
            "  - {}: {}",
            noun.display_id(&r.hash),
            concise_fetch_error(err, &r.hash)
        ));
    }
    if failed.len() > MAX_LISTED_FAILURES {
        lines.push(format!(
            "  ... and {} more",
            failed.len() - MAX_LISTED_FAILURES
        ));
    }
    lines
}

/// Drop the id the client's error repeats: the line already starts with
/// it, so `Network error fetching blob <hash>: <cause>` reads as
/// `network error: <cause>`. Anything else is returned unchanged.
fn concise_fetch_error<'a>(err: &'a str, id: &str) -> std::borrow::Cow<'a, str> {
    if let Some(rest) = err.strip_prefix("Network error fetching ") {
        // `<kind> <id>: <cause>`
        if let Some((_kind, tail)) = rest.split_once(' ') {
            if let Some(cause) = tail.strip_prefix(id).and_then(|t| t.strip_prefix(": ")) {
                return format!("network error: {cause}").into();
            }
        }
    }
    err.into()
}

/// Why [`store_verified_blob`] stored nothing.
#[derive(Debug)]
pub enum StoreBlobError {
    /// The bytes hash to this, not to the blob's name.
    HashMismatch(String),
    /// A level of `.socket/blobs/<hash>` (the leaf included) is a link,
    /// whose target is not socket-patch's to write (see
    /// [`containment`](crate::utils::containment)).
    Linked(std::io::Error),
    /// A disk error while staging or renaming.
    Write(std::io::Error),
}

impl std::fmt::Display for StoreBlobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HashMismatch(actual) => {
                write!(f, "content hash mismatch: content hashes to {actual}")
            }
            Self::Linked(e) | Self::Write(e) => write!(f, "{e}"),
        }
    }
}

/// Store in-memory `bytes` as the content-addressed blob `blobs_dir/<hash>`:
/// the one writer for blobs that arrive inline (a patch view's
/// `blobContent` / `beforeBlobContent`), with the same rules as the
/// download path ([`stream_cache_entry_atomic`]): refused when any level
/// of the entry below `blobs_dir`'s parent is a link, verified against its
/// git-sha256 name BEFORE anything is written, then staged and renamed into
/// place (never truncated in place). An existing entry that already
/// verifies is never rewritten. Returns whether the entry was NEWLY
/// created. `blobs_dir` is created on demand.
pub async fn store_verified_blob(
    blobs_dir: &Path,
    hash: &str,
    bytes: &[u8],
) -> Result<bool, StoreBlobError> {
    let dest = blobs_dir.join(hash);
    guard_cache_entry(&dest).map_err(StoreBlobError::Linked)?;
    let actual = compute_git_sha256_from_bytes(bytes);
    if !blob_hash_matches(hash, &actual) {
        return Err(StoreBlobError::HashMismatch(actual));
    }
    if let Ok(existing) = crate::utils::fs::read_regular_to_bytes(&dest).await {
        if blob_hash_matches(hash, &compute_git_sha256_from_bytes(&existing)) {
            return Ok(false);
        }
    }
    let existed = tokio::fs::symlink_metadata(&dest).await.is_ok();
    tokio::fs::create_dir_all(blobs_dir)
        .await
        .map_err(StoreBlobError::Write)?;
    let stage = crate::utils::fs::stage_path(&dest, ".socket-dl-");
    let written = async {
        tokio::fs::write(&stage, bytes).await?;
        tokio::fs::rename(&stage, &dest).await
    }
    .await;
    if let Err(e) = written {
        let _ = tokio::fs::remove_file(&stage).await;
        return Err(StoreBlobError::Write(e));
    }
    Ok(!existed)
}

/// Refuse a cache entry (`<socket>/blobs/<hash>`, `<socket>/diffs/<id>`)
/// when it, or a level between it and the directory holding `blobs/` /
/// `diffs/`, is a link: a committed `.socket/blobs` (or
/// `.socket/blobs/<hash>`) symlink would otherwise redirect the write out
/// of the project.
fn guard_cache_entry(dest: &Path) -> std::io::Result<()> {
    let root = dest.parent().and_then(Path::parent).unwrap_or(dest);
    crate::utils::containment::ensure_unlinked(root, dest, "write")
}

/// Stream `body` to `dest` atomically: copy it chunk by chunk into a temp
/// file in the same directory, check it against `expected_hash` (a blob's
/// git-sha256 name) when given, then `rename(2)` it over `dest`. The body is
/// never held in memory whole.
///
/// [`get_missing_blobs`] only tests for presence, so a torn entry left by
/// an in-place write would be trusted until a `repair` re-hashed it
/// ([`get_corrupt_blobs`]); stage+rename makes the final path either the
/// complete bytes or what was there before.
///
/// Deliberately LIGHTER than [`crate::utils::fs::atomic_write_bytes`] (no
/// file fsync, no dir fsync, `.socket-dl-` prefix): these are re-downloadable
/// content-addressed cache entries, not user-owned files — post-crash loss
/// of a cache entry is harmless, so the extra durability isn't worth the
/// I/O. Do not "consolidate" this into the hardened writer.
async fn stream_cache_entry_atomic(
    dest: &Path,
    body: &mut BinaryBody,
    expected_hash: Option<&str>,
) -> Result<(), EntryError> {
    let parent = dest.parent().ok_or_else(|| {
        EntryError::Write(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cache entry path has no parent directory",
        ))
    })?;
    // The cache directory (`.socket/blobs/`) is created here, by the first
    // download, and nowhere earlier. A fetch that lands
    // nothing (all 404, offline, every hash mismatched, every body cut
    // short) must not leave an empty directory behind for the user to
    // commit, so a failure removes the directories this call created, while
    // they are still empty. An uncreatable parent surfaces as this entry's
    // write failure, like any other disk error.
    guard_cache_entry(dest).map_err(EntryError::Write)?;
    let mut created_dirs = Vec::new();
    for dir in parent.ancestors() {
        if dir.as_os_str().is_empty() || tokio::fs::symlink_metadata(dir).await.is_ok() {
            break;
        }
        created_dirs.push(dir);
    }
    let stage = crate::utils::fs::stage_path(dest, ".socket-dl-");

    let result = async {
        // Inside the cleanup scope: a `create_dir_all` that makes some
        // ancestors and then fails must not leave them behind either.
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(EntryError::Write)?;
        let size = stage_body(&stage, body).await?;
        if let Some(expected) = expected_hash {
            let actual = hash_staged_blob(&stage, size)
                .await
                .map_err(EntryError::Write)?;
            if !blob_hash_matches(expected, &actual) {
                return Err(EntryError::HashMismatch(actual));
            }
        }
        tokio::fs::rename(&stage, dest)
            .await
            .map_err(EntryError::Write)
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&stage).await;
        // Deepest first; `remove_dir` only succeeds while a dir is empty.
        for dir in created_dirs {
            let _ = tokio::fs::remove_dir(dir).await;
        }
    }
    result
}

/// Check the staged bytes against the size `stage_body` actually wrote.
/// A fresh stat alone would miss a file that changed length after the flush.
async fn hash_staged_blob(stage: &Path, size: u64) -> std::io::Result<String> {
    let stage = stage.to_path_buf();
    crate::utils::fs::asyncify(move || {
        let (file, _) = crate::utils::fs::open_regular_file_sync(&stage)?;
        compute_git_sha256_from_std_reader(size, file)
    })
    .await
}

/// Copy `body` chunk by chunk into a new file at `stage`, returning the
/// byte count. Only one chunk is held in memory at a time.
async fn stage_body(stage: &Path, body: &mut BinaryBody) -> Result<u64, EntryError> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::File::create(stage)
        .await
        .map_err(EntryError::Write)?;
    let mut size: u64 = 0;
    while let Some(chunk) = body.chunk().await.map_err(EntryError::Body)? {
        let chunk = chunk.as_ref();
        file.write_all(chunk).await.map_err(EntryError::Write)?;
        size += chunk.len() as u64;
    }
    file.flush().await.map_err(EntryError::Write)?;
    Ok(size)
}

/// Why one cache entry was not stored.
#[derive(Debug)]
enum EntryError {
    /// The response body failed or stalled mid-read.
    Body(ApiError),
    /// A disk error while staging, hashing or renaming.
    Write(std::io::Error),
    /// The blob's content hashed to this, not to its name.
    HashMismatch(String),
}

/// The hasher emits lowercase hex, but [`ApiClient::fetch_blob`] accepts an
/// uppercase manifest hash too, so the comparison ignores ASCII case.
fn blob_hash_matches(expected: &str, actual: &str) -> bool {
    expected.eq_ignore_ascii_case(actual)
}

/// Download the blobs `ids` sequentially into `dir/<hash>`, each verified
/// against its git-sha256 name.
async fn download_entries(
    ids: &[String],
    dir: &Path,
    client: &ApiClient,
    on_progress: Option<&OnProgress>,
) -> FetchMissingBlobsResult {
    let total = ids.len();
    let mut downloaded: usize = 0;
    let mut failed: usize = 0;
    let mut results: Vec<BlobFetchResult> = Vec::with_capacity(total);

    for (i, id) in ids.iter().enumerate() {
        if let Some(ref cb) = on_progress {
            cb(id, i + 1, total);
        }

        let error = match client.fetch_blob(id).await {
            Ok(Some(mut body)) => {
                match stream_cache_entry_atomic(&dir.join(id), &mut body, Some(id)).await {
                    Ok(()) => None,
                    Err(EntryError::Body(e)) => Some(e.to_string()),
                    Err(EntryError::Write(e)) => {
                        Some(format!("Failed to write blob to disk: {}", e))
                    }
                    Err(EntryError::HashMismatch(actual)) => Some(format!(
                        "Content hash mismatch: expected {}, got {}",
                        id, actual
                    )),
                }
            }
            Ok(None) => Some("Blob not found on server".to_string()),
            Err(e) => Some(e.to_string()),
        };
        if error.is_none() {
            downloaded += 1;
        } else {
            failed += 1;
        }
        results.push(BlobFetchResult {
            hash: id.clone(),
            success: error.is_none(),
            error,
        });
    }

    FetchMissingBlobsResult {
        total,
        downloaded,
        failed,
        skipped: 0,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::schema::{PatchFileInfo, PatchManifest, PatchRecord};

    /// The sweep hashes files in a directory the user owns. A pipe where a
    /// blob was a moment ago must read as "not this blob" at once: a plain
    /// open(2) of a FIFO waits for a writer that never comes.
    #[cfg(unix)]
    #[tokio::test]
    async fn blob_file_is_intact_does_not_block_on_a_fifo() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let hash = compute_git_sha256_from_bytes(b"contents");
        let blob = dir.path().join(&hash);
        std::fs::write(&blob, b"contents").unwrap();
        assert!(blob_file_is_intact(&blob, &hash).await);
        assert!(!blob_file_is_intact(&blob, &"0".repeat(64)).await);

        let fifo = dir.path().join("fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);
        let deadline = std::time::Duration::from_secs(5);
        let verdict = tokio::time::timeout(deadline, blob_file_is_intact(&fifo, &hash)).await;
        if verdict.is_err() {
            // Release the reader wedged in open(2) so the test binary can
            // exit, then fail.
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo);
        }
        assert_eq!(verdict.ok(), Some(false), "a FIFO must fail fast");
    }

    fn make_manifest_with_hashes(after_hashes: &[&str]) -> PatchManifest {
        let mut files = HashMap::new();
        for (i, ah) in after_hashes.iter().enumerate() {
            files.insert(
                format!("package/file{}.js", i),
                PatchFileInfo {
                    before_hash: format!("before{}{:06}", "0".repeat(58), i),
                    after_hash: ah.to_string(),
                    mode: None,
                },
            );
        }

        let mut patches = HashMap::new();
        patches.insert(
            "pkg:npm/test@1.0.0".to_string(),
            PatchRecord {
                uuid: "test-uuid".to_string(),
                exported_at: "2024-01-01T00:00:00Z".to_string(),
                files,
                vulnerabilities: HashMap::new(),
                description: "test".to_string(),
                license: "MIT".to_string(),
                tier: "free".to_string(),
            },
        );

        PatchManifest {
            patches,
            setup: None,
        }
    }

    #[tokio::test]
    async fn test_get_missing_blobs_all_missing() {
        let dir = tempfile::tempdir().unwrap();
        let blobs_path = dir.path().join("blobs");
        tokio::fs::create_dir_all(&blobs_path).await.unwrap();

        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let manifest = make_manifest_with_hashes(&[&h1, &h2]);

        let missing = get_missing_blobs(&manifest, &blobs_path).await;
        assert_eq!(missing.len(), 2);
        assert!(missing.contains(&h1));
        assert!(missing.contains(&h2));
    }

    #[tokio::test]
    async fn test_get_missing_blobs_some_present() {
        let dir = tempfile::tempdir().unwrap();
        let blobs_path = dir.path().join("blobs");
        tokio::fs::create_dir_all(&blobs_path).await.unwrap();

        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);

        // Write h1 to disk so it is NOT missing
        tokio::fs::write(blobs_path.join(&h1), b"data")
            .await
            .unwrap();

        let manifest = make_manifest_with_hashes(&[&h1, &h2]);
        let missing = get_missing_blobs(&manifest, &blobs_path).await;
        assert_eq!(missing.len(), 1);
        assert!(missing.contains(&h2));
        assert!(!missing.contains(&h1));
    }

    #[tokio::test]
    async fn test_get_missing_blobs_empty_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let blobs_path = dir.path().join("blobs");
        tokio::fs::create_dir_all(&blobs_path).await.unwrap();

        let manifest = PatchManifest::new();
        let missing = get_missing_blobs(&manifest, &blobs_path).await;
        assert!(missing.is_empty());
    }

    #[tokio::test]
    async fn cache_presence_ignores_files_with_invalid_blob_names() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("blobs");
        std::fs::create_dir(&blobs).unwrap();
        std::fs::write(blobs.join("invalid"), b"unrelated").unwrap();
        std::fs::write(dir.path().join("manifest.json"), b"{}").unwrap();
        let mut manifest = make_manifest_with_hashes(&["invalid"]);
        let files = &mut manifest.patches.values_mut().next().unwrap().files;
        files.values_mut().next().unwrap().before_hash = "../manifest.json".into();
        assert_eq!(
            get_missing_blobs(&manifest, &blobs).await,
            HashSet::from(["invalid".to_string()])
        );
        assert_eq!(
            get_missing_before_blobs(&manifest, &blobs).await,
            HashSet::from(["../manifest.json".to_string()])
        );
        assert!(get_corrupt_blobs(&manifest, &blobs).await.is_empty());
    }

    #[tokio::test]
    async fn a_deletion_needs_no_after_blob_but_an_invalid_name_is_still_missing() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("blobs");
        let manifest = make_manifest_with_hashes(&["", "invalid"]);
        let expected = HashSet::from(["invalid".to_string()]);
        assert_eq!(get_missing_blobs(&manifest, &blobs).await, expected);
        std::fs::create_dir(&blobs).unwrap();
        std::fs::write(blobs.join("invalid"), b"unrelated").unwrap();
        assert_eq!(get_missing_blobs(&manifest, &blobs).await, expected);
    }

    #[tokio::test]
    async fn cache_probes_keep_original_and_patched_references_separate() {
        let dir = tempfile::tempdir().unwrap();
        let present = "a".repeat(64);
        let before = "b".repeat(64);
        let after = "c".repeat(64);
        std::fs::write(dir.path().join(&present), b"present").unwrap();
        let mut manifest = make_manifest_with_hashes(&[&present, &after, &after, &present]);
        let files = &mut manifest.patches.values_mut().next().unwrap().files;
        for (i, hash) in [&before, &present, &before, ""].into_iter().enumerate() {
            files
                .get_mut(&format!("package/file{i}.js"))
                .unwrap()
                .before_hash = hash.to_owned();
        }

        assert_eq!(
            get_missing_blobs(&manifest, dir.path()).await,
            HashSet::from([after])
        );
        assert_eq!(
            get_missing_before_blobs(&manifest, dir.path()).await,
            HashSet::from([before])
        );
    }

    /// A present blob is corrupt exactly when its bytes do not hash to its
    /// name: the CRLF checkout and the truncation are caught for both the
    /// after and the before blob, while an intact, a missing and an
    /// unreferenced entry are not.
    #[tokio::test]
    async fn corrupt_blobs_are_the_present_ones_that_do_not_hash_to_their_name() {
        let dir = tempfile::tempdir().unwrap();
        let blobs_path = dir.path().join("blobs");
        tokio::fs::create_dir_all(&blobs_path).await.unwrap();

        let intact = b"line one\nline two\n";
        let crlf = b"patched\nbytes\n";
        let truncated = b"the original file\n";
        let h_intact = compute_git_sha256_from_bytes(intact);
        let h_crlf = compute_git_sha256_from_bytes(crlf);
        let h_truncated = compute_git_sha256_from_bytes(truncated);
        let h_missing = "c".repeat(64);

        let mut manifest = make_manifest_with_hashes(&[&h_intact, &h_crlf, &h_missing]);
        manifest
            .patches
            .get_mut("pkg:npm/test@1.0.0")
            .unwrap()
            .files
            .get_mut("package/file0.js")
            .unwrap()
            .before_hash = h_truncated.clone();

        tokio::fs::write(blobs_path.join(&h_intact), intact)
            .await
            .unwrap();
        tokio::fs::write(blobs_path.join(&h_crlf), b"patched\r\nbytes\r\n")
            .await
            .unwrap();
        tokio::fs::write(blobs_path.join(&h_truncated), &truncated[..4])
            .await
            .unwrap();
        // Unreferenced junk is the sweep's business, not this check's.
        tokio::fs::write(blobs_path.join("d".repeat(64)), b"junk")
            .await
            .unwrap();

        let corrupt = get_corrupt_blobs(&manifest, &blobs_path).await;
        assert_eq!(
            corrupt,
            HashSet::from([h_crlf, h_truncated]),
            "only the present, referenced, mismatching blobs"
        );
        assert!(get_missing_blobs(&manifest, &blobs_path)
            .await
            .contains(&h_missing));
    }

    #[tokio::test]
    async fn corruption_checks_only_read_regular_files_with_valid_blob_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let intact = compute_git_sha256_from_bytes(b"contents").to_ascii_uppercase();
        let directory = "a".repeat(64);
        let corrupt = "B".repeat(64);
        std::fs::write(path.join(&intact), b"contents").unwrap();
        std::fs::create_dir(path.join(&directory)).unwrap();
        std::fs::write(path.join(&corrupt), b"wrong bytes").unwrap();
        std::fs::write(path.join("invalid"), b"unrelated").unwrap();
        let link = "c".repeat(64);
        let dangling = "d".repeat(64);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&corrupt, path.join(&link)).unwrap();
            std::os::unix::fs::symlink("absent", path.join(&dangling)).unwrap();
        }
        let manifest = make_manifest_with_hashes(&[
            &intact, &directory, &corrupt, "invalid", &link, &dangling,
        ]);
        assert_eq!(
            get_corrupt_blobs(&manifest, path).await,
            HashSet::from([corrupt])
        );
    }

    fn ok(id: &str) -> BlobFetchResult {
        BlobFetchResult {
            hash: id.to_string(),
            success: true,
            error: None,
        }
    }

    #[test]
    fn format_fetch_result_lists_successes_then_failures() {
        let result = FetchMissingBlobsResult {
            total: 3,
            downloaded: 2,
            failed: 1,
            skipped: 0,
            results: vec![
                ok(&"a".repeat(64)),
                ok(&"b".repeat(64)),
                failure(&"c".repeat(64), "Blob not found on server"),
            ],
        };
        assert_eq!(
            format_fetch_result(&result),
            "Downloaded 2 blobs\nFailed to download 1 blob\n  - cccccccccccc...: Blob not found on server"
        );
    }

    #[test]
    fn format_fetch_result_without_failures() {
        let counts = |downloaded, skipped| FetchMissingBlobsResult {
            total: downloaded + skipped,
            downloaded,
            skipped,
            ..Default::default()
        };
        assert_eq!(
            format_fetch_result(&counts(0, 0)),
            "All blobs are present locally."
        );
        assert_eq!(format_fetch_result(&counts(3, 0)), "Downloaded 3 blobs");
        // Every blob already on disk is a line of its own, never blank.
        assert_eq!(
            format_fetch_result(&counts(0, 2)),
            "2 blobs already present locally"
        );
        assert_eq!(
            format_fetch_result(&counts(1, 2)),
            "Downloaded 1 blob\n2 blobs already present locally"
        );
    }

    #[test]
    fn a_failure_without_an_error_reads_unknown_error() {
        let nameless = BlobFetchResult {
            hash: "d".into(),
            success: false,
            error: None,
        };
        assert_eq!(
            format_fetch_failures(&failed_result(vec![nameless]), BLOB),
            vec!["Failed to download 1 blob", "  - d: unknown error"]
        );
    }

    /// A [`BinaryBody`] streaming `bytes` from a local mock server. The
    /// server is returned so it outlives the read.
    async fn served_body(bytes: &[u8]) -> (wiremock::MockServer, BinaryBody) {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
            .mount(&server)
            .await;
        let client = ApiClient::new(crate::api::client::ApiClientOptions {
            api_url: server.uri(),
            api_token: None,
            route: crate::api::client::ApiRoute::Proxy,
        });
        let body = client
            .fetch_blob(&"a".repeat(64))
            .await
            .unwrap()
            .expect("200 serves a body");
        (server, body)
    }

    #[tokio::test]
    async fn a_staged_blob_must_still_match_the_downloaded_size() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        let bytes = vec![42; 8193];
        let (_server, mut body) = served_body(&bytes).await;
        let size = stage_body(&stage, &mut body).await.unwrap();
        assert_eq!(
            hash_staged_blob(&stage, size).await.unwrap(),
            compute_git_sha256_from_bytes(&bytes)
        );
        for changed in [size - 1, size + 1] {
            std::fs::write(&stage, vec![42; changed as usize]).unwrap();
            let err = hash_staged_blob(&stage, size).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        }
    }

    /// [`stream_cache_entry_atomic`] with no hash check, over `bytes`.
    async fn write_cache_entry_atomic(dest: &Path, bytes: &[u8]) -> Result<(), EntryError> {
        let (_server, mut body) = served_body(bytes).await;
        stream_cache_entry_atomic(dest, &mut body, None).await
    }

    /// The download path refuses a linked `.socket/blobs` (a committed
    /// link to a shared cache or another project) and a linked
    /// `.socket/blobs/<hash>` entry, end to end through
    /// [`fetch_blobs_by_hash`]: the blob is reported failed and nothing is
    /// written at the link's target.
    #[cfg(unix)]
    #[tokio::test]
    async fn download_refuses_a_linked_blobs_dir_or_entry() {
        let bytes = b"patched\n";
        let hash = compute_git_sha256_from_bytes(bytes);
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
            .mount(&server)
            .await;
        let client = ApiClient::new(crate::api::client::ApiClientOptions {
            api_url: server.uri(),
            api_token: None,
            route: crate::api::client::ApiRoute::Proxy,
        });
        let tmp = tempfile::tempdir().unwrap();
        let hashes: HashSet<String> = [hash.clone()].into_iter().collect();

        // A linked `.socket/blobs` directory.
        let shared = tmp.path().join("shared-cache");
        std::fs::create_dir_all(&shared).unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(proj.join(".socket")).unwrap();
        std::os::unix::fs::symlink(&shared, proj.join(".socket/blobs")).unwrap();
        let res = fetch_blobs_by_hash(&hashes, &proj.join(".socket/blobs"), &client, None).await;
        assert_eq!((res.downloaded, res.failed), (0, 1), "{res:?}");
        let err = res.results[0].error.clone().unwrap_or_default();
        assert!(
            err.contains(crate::utils::containment::LINKED_LEVEL_MARKER),
            "{err}"
        );
        assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);

        // A dangling `.socket/blobs/<hash>` link: `get_missing`-style
        // presence probes see it as missing, and the write must not follow it.
        let proj2 = tmp.path().join("proj2");
        std::fs::create_dir_all(proj2.join(".socket/blobs")).unwrap();
        let victim = tmp.path().join("victim");
        std::os::unix::fs::symlink(&victim, proj2.join(".socket/blobs").join(&hash)).unwrap();
        let res = fetch_blobs_by_hash(&hashes, &proj2.join(".socket/blobs"), &client, None).await;
        assert_eq!((res.downloaded, res.failed), (0, 1), "{res:?}");
        assert!(!victim.exists(), "nothing is written through the link");
    }

    #[tokio::test]
    async fn test_write_cache_entry_atomic_writes_exact_bytes_no_litter() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("a".repeat(64));
        write_cache_entry_atomic(&dest, b"blob-content")
            .await
            .unwrap();

        assert_eq!(tokio::fs::read(&dest).await.unwrap(), b"blob-content");
        // The stage file must have been renamed away, not left behind: the
        // directory holds exactly the final entry and nothing dot-prefixed.
        let entries: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "only the final entry should remain: {entries:?}"
        );
        assert!(
            !entries[0].starts_with(".socket-dl-"),
            "no staging turd should survive: {entries:?}"
        );
    }

    #[tokio::test]
    async fn test_write_cache_entry_atomic_replaces_existing_completely() {
        // A torn rewrite must not be observable: writing over an existing
        // entry leaves the new bytes whole, never a prefix-of-old + new mix.
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("entry");
        tokio::fs::write(&dest, b"old-and-longer-content")
            .await
            .unwrap();

        write_cache_entry_atomic(&dest, b"new").await.unwrap();
        assert_eq!(tokio::fs::read(&dest).await.unwrap(), b"new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn test_write_cache_entry_atomic_rename_failure_removes_stage() {
        // Rename-failure arm: the stage write succeeds, but `dest` is an
        // existing DIRECTORY, so the rename(file -> dir) fails on unix and
        // Windows alike (no perms tricks needed; works as root too). The
        // stage must be removed, leaving the directory exactly as it was.
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("entry");
        std::fs::create_dir(&dest).unwrap();

        let result = write_cache_entry_atomic(&dest, b"bytes").await;
        assert!(
            result.is_err(),
            "rename over an existing directory must fail"
        );
        assert!(dest.is_dir(), "dest must still be the original directory");
        let entries: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec!["entry".to_string()],
            "no .socket-dl-* stage may survive the failed rename: {entries:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_write_cache_entry_atomic_stage_write_failure_no_litter() {
        // Stage-write-failure arm: the parent directory denies writes, so
        // the stage file itself cannot be created. The error propagates and
        // the directory stays empty — no stage, no dest.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ro = dir.path().join("ro");
        std::fs::create_dir(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();

        // Precondition probe: under root / CAP_DAC_OVERRIDE the mode bits
        // do not deny writes and the Err arm under test cannot fire — skip
        // rather than pass vacuously.
        let probe = ro.join(".probe");
        if std::fs::write(&probe, b"").is_ok() {
            let _ = std::fs::remove_file(&probe);
            eprintln!("skipping: directory mode bits do not deny writes here (root?)");
            return;
        }

        let result = write_cache_entry_atomic(&ro.join("x"), b"bytes").await;
        let err = result.expect_err("stage write into a read-only dir must fail");
        assert!(
            matches!(&err, EntryError::Write(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );

        // Restore before asserting/teardown so cleanup cannot mask failure.
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!ro.join("x").exists(), "dest must not exist");
        assert_eq!(
            std::fs::read_dir(&ro).unwrap().count(),
            0,
            "no stage litter may survive the failed stage write"
        );
    }

    fn failure(id: &str, error: &str) -> BlobFetchResult {
        BlobFetchResult {
            hash: id.to_string(),
            success: false,
            error: Some(error.to_string()),
        }
    }

    fn failed_result(results: Vec<BlobFetchResult>) -> FetchMissingBlobsResult {
        FetchMissingBlobsResult {
            total: results.len(),
            failed: results.len(),
            results,
            ..Default::default()
        }
    }

    #[test]
    fn artifact_noun_counts_singular_and_plural() {
        assert_eq!(BLOB.count(0), "0 blobs");
        assert_eq!(BLOB.count(1), "1 blob");
        assert_eq!(BLOB.count(2), "2 blobs");
        assert_eq!(DIFF_ARCHIVE.count(1), "1 diff archive");
        assert_eq!(DIFF_ARCHIVE.count(3), "3 diff archives");
        assert_eq!(PACKAGE_ARCHIVE.count(1), "1 package archive");
    }

    #[test]
    fn display_id_abbreviates_only_long_blob_hashes() {
        assert_eq!(BLOB.display_id(&"a".repeat(64)), "aaaaaaaaaaaa...");
        // Exactly 12 characters: nothing cut, so no ellipsis.
        assert_eq!(BLOB.display_id("abcdefabcdef"), "abcdefabcdef");
        assert_eq!(BLOB.display_id("22"), "22");
        assert_eq!(BLOB.display_id(""), "");
        // Multibyte: counted in chars, never sliced mid-char.
        assert_eq!(
            BLOB.display_id(&"é".repeat(13)),
            format!("{}...", "é".repeat(12))
        );
        // UUIDs are the lookup key: always in full.
        let uuid = "11111111-1111-4111-8111-111111111111";
        assert_eq!(DIFF_ARCHIVE.display_id(uuid), uuid);
    }

    #[test]
    fn failures_are_listed_in_sorted_order_regardless_of_input_order() {
        let ids = ["e", "b", "a", "d", "c", "g", "f"];
        let result = failed_result(ids.iter().map(|id| failure(id, "x")).collect());
        assert_eq!(
            format_fetch_failures(&result, BLOB),
            vec![
                "Failed to download 7 blobs",
                "  - a: x",
                "  - b: x",
                "  - c: x",
                "  - d: x",
                "  - e: x",
                "  ... and 2 more",
            ]
        );
    }

    #[test]
    fn successes_and_failures_split_cleanly() {
        let mut result = failed_result(vec![failure("abc", "boom")]);
        result.total = 3;
        result.downloaded = 1;
        result.skipped = 1;
        assert_eq!(
            format_fetch_successes(&result, BLOB),
            vec!["Downloaded 1 blob", "1 blob already present locally"]
        );
        assert_eq!(
            format_fetch_failures(&result, BLOB),
            vec!["Failed to download 1 blob", "  - abc: boom"]
        );
        assert!(format_fetch_failures(&FetchMissingBlobsResult::default(), BLOB).is_empty());
        assert!(format_fetch_successes(&FetchMissingBlobsResult::default(), BLOB).is_empty());
    }

    #[test]
    fn concise_fetch_error_drops_only_the_repeated_id() {
        assert_eq!(
            concise_fetch_error("Network error fetching blob abc: timed out", "abc"),
            "network error: timed out"
        );
        // A different id (or any other shape) is left alone.
        assert_eq!(
            concise_fetch_error("Network error fetching blob zzz: timed out", "abc"),
            "Network error fetching blob zzz: timed out"
        );
        assert_eq!(
            concise_fetch_error("Blob not found on server", "abc"),
            "Blob not found on server"
        );
        assert_eq!(
            concise_fetch_error("Network error fetching ", "abc"),
            "Network error fetching "
        );
    }

    /// A blob named for the git-sha256 of `bytes`, written into `dir`.
    async fn write_named_blob(dir: &Path, bytes: &[u8]) -> String {
        tokio::fs::create_dir_all(dir).await.unwrap();
        let hash = compute_git_sha256_from_bytes(bytes);
        tokio::fs::write(dir.join(&hash), bytes).await.unwrap();
        hash
    }

    #[tokio::test]
    async fn legacy_blob_is_read_only_when_it_hashes_to_its_name() {
        let socket = tempfile::tempdir().unwrap();
        let legacy = socket.path().join(LEGACY_BLOBS_DIR);
        let good = write_named_blob(&legacy, b"patched bytes").await;
        assert_eq!(
            read_legacy_blob(&legacy, &good).await.as_deref(),
            Some(&b"patched bytes"[..])
        );

        // Rewritten content (a line-ending-converting checkout, a truncated
        // file) is not the blob its name says.
        let torn = "c".repeat(64);
        tokio::fs::write(legacy.join(&torn), b"not that content")
            .await
            .unwrap();
        assert_eq!(read_legacy_blob(&legacy, &torn).await, None);

        // Absent, a directory, and a name that is not a blob hash.
        assert_eq!(read_legacy_blob(&legacy, &"d".repeat(64)).await, None);
        let dir_entry = "e".repeat(64);
        tokio::fs::create_dir(legacy.join(&dir_entry))
            .await
            .unwrap();
        assert_eq!(read_legacy_blob(&legacy, &dir_entry).await, None);
        assert_eq!(read_legacy_blob(&legacy, "../manifest.json").await, None);
        assert_eq!(read_legacy_blob(&legacy, "").await, None);
    }

    #[tokio::test]
    async fn legacy_preview_preserves_order_and_staging_keeps_the_verified_bytes() {
        let socket = tempfile::tempdir().unwrap();
        let legacy = socket.path().join(LEGACY_BLOBS_DIR);
        let empty = write_named_blob(&legacy, b"").await;
        let binary = write_named_blob(&legacy, b"\0\xff").await;
        let torn = write_named_blob(&legacy, b"original").await;
        std::fs::write(legacy.join(&torn), b"changed").unwrap();
        let absent = "e".repeat(64);
        let invalid = "../manifest.json".to_string();
        let wanted = [
            binary.clone(),
            absent.clone(),
            empty.clone(),
            torn.clone(),
            invalid.clone(),
            binary.clone(),
        ];

        assert_eq!(
            legacy_blobs_available(&wanted, &legacy).await,
            [binary.clone(), empty.clone(), binary.clone()]
        );
        let (missing, found) = resolve_legacy_blobs(wanted.into_iter().collect(), &legacy).await;
        std::fs::write(legacy.join(&binary), b"changed").unwrap();
        assert_eq!(missing, HashSet::from([absent, torn, invalid]));
        assert_eq!(
            found,
            HashMap::from([(empty, Vec::new()), (binary, b"\0\xff".to_vec())])
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn repair_preview_excludes_linked_destinations() {
        let socket = tempfile::tempdir().unwrap();
        let legacy = socket.path().join(LEGACY_BLOBS_DIR);
        let blobs = socket.path().join("blobs");
        let hash = write_named_blob(&legacy, b"legacy").await;
        let wanted = vec![hash.clone()];
        assert_eq!(
            preview_legacy_restore(wanted.clone(), &legacy, &blobs).await,
            wanted
        );
        assert!(!blobs.exists());
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), &blobs).unwrap();
        assert!(preview_legacy_restore(wanted.clone(), &legacy, &blobs)
            .await
            .is_empty());
        assert!(restore_from_legacy_dir(&wanted, &legacy, &blobs)
            .await
            .is_empty());
        assert!(!outside.path().join(&hash).exists());
        std::fs::remove_file(&blobs).unwrap();
        std::fs::create_dir(&blobs).unwrap();
        std::os::unix::fs::symlink(outside.path().join("missing"), blobs.join(&hash)).unwrap();
        assert!(preview_legacy_restore(wanted.clone(), &legacy, &blobs)
            .await
            .is_empty());
        assert!(restore_from_legacy_dir(&wanted, &legacy, &blobs)
            .await
            .is_empty());
        assert_eq!(legacy_blobs_available(&wanted, &legacy).await, wanted);
        assert!(!outside.path().join("missing").exists());
    }

    /// Neither a linked entry nor a linked folder is followed: the read
    /// must not leave `.socket/`.
    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_blob_read_never_follows_a_link() {
        let outside = tempfile::tempdir().unwrap();
        let hash = write_named_blob(outside.path(), b"elsewhere").await;

        let socket = tempfile::tempdir().unwrap();
        let legacy = socket.path().join(LEGACY_BLOBS_DIR);
        tokio::fs::create_dir_all(&legacy).await.unwrap();
        std::os::unix::fs::symlink(outside.path().join(&hash), legacy.join(&hash)).unwrap();
        assert_eq!(read_legacy_blob(&legacy, &hash).await, None);
        let wanted = HashSet::from([hash.clone()]);
        let (missing, found) = resolve_legacy_blobs(wanted.clone(), &legacy).await;
        assert_eq!(missing, wanted);
        assert!(found.is_empty());

        let socket = tempfile::tempdir().unwrap();
        let legacy = socket.path().join(LEGACY_BLOBS_DIR);
        std::os::unix::fs::symlink(outside.path(), &legacy).unwrap();
        assert_eq!(read_legacy_blob(&legacy, &hash).await, None);
        assert!(legacy_blobs_available(std::slice::from_ref(&hash), &legacy)
            .await
            .is_empty());
        let blobs = socket.path().join("blobs");
        assert!(restore_from_legacy_dir(&[hash], &legacy, &blobs)
            .await
            .is_empty());
        assert!(!blobs.exists());
    }

    #[tokio::test]
    async fn restore_from_legacy_dir_copies_what_verifies_and_nothing_else() {
        let socket = tempfile::tempdir().unwrap();
        let legacy = socket.path().join(LEGACY_BLOBS_DIR);
        let blobs = socket.path().join("blobs");
        let missing = write_named_blob(&legacy, b"one").await;
        let corrupt = write_named_blob(&legacy, b"two").await;
        // `blobs/` holds a torn copy of the second one.
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        tokio::fs::write(blobs.join(&corrupt), b"t").await.unwrap();
        let torn_legacy = "c".repeat(64);
        tokio::fs::write(legacy.join(&torn_legacy), b"wrong")
            .await
            .unwrap();
        let absent = "d".repeat(64);
        let wanted = vec![
            missing.clone(),
            corrupt.clone(),
            torn_legacy.clone(),
            absent.clone(),
        ];

        assert_eq!(
            legacy_blobs_available(&wanted, &legacy).await,
            vec![missing.clone(), corrupt.clone()]
        );
        assert_eq!(
            restore_from_legacy_dir(&wanted, &legacy, &blobs).await,
            vec![missing.clone(), corrupt.clone()]
        );
        assert_eq!(tokio::fs::read(blobs.join(&missing)).await.unwrap(), b"one");
        assert_eq!(tokio::fs::read(blobs.join(&corrupt)).await.unwrap(), b"two");
        assert!(!blobs.join(&torn_legacy).exists());
        assert!(!blobs.join(&absent).exists());
        // The legacy folder is read, never changed.
        assert_eq!(
            tokio::fs::read(legacy.join(&missing)).await.unwrap(),
            b"one"
        );

        // No legacy folder: nothing to copy, and `blobs/` is not created.
        let bare = tempfile::tempdir().unwrap();
        let bare_blobs = bare.path().join("blobs");
        assert!(
            restore_from_legacy_dir(&wanted, &bare.path().join(LEGACY_BLOBS_DIR), &bare_blobs)
                .await
                .is_empty()
        );
        assert!(!bare_blobs.exists());
    }
}
