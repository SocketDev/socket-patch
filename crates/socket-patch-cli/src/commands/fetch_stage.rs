//! Patch-source staging for `apply`: where the patch pipeline reads
//! per-file blobs from, downloading what's missing into a transient overlay
//! (a `.socket-stage-apply-blobs-*` directory under `.socket/`). The
//! persistent `.socket/blobs` cache is only ever read; downloads are
//! discarded when the overlay drops (filling the cache is `repair`'s job,
//! so `apply` leaves `.socket/` as it found it).
//!
//! A blob `.socket/blobs` lacks is looked for in `.socket/blob` before it
//! is downloaded: an older commit layout kept a project's patch files
//! there, and such a project has them in its repository but nowhere the
//! cache looks. Each is read into memory, verified against its name, and
//! handed to the pipeline as an in-memory source, so nothing is written
//! and a run that finds them all needs no network.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use socket_patch_core::api::blob_fetcher::{
    fetch_blobs_replacing, get_missing_blobs, legacy_dir_exists, read_legacy_blob,
    FetchMissingBlobsResult, LEGACY_BLOBS_DIR,
};
use socket_patch_core::crawlers::Ecosystem;
use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::patch::apply::PatchSources;
use tempfile::TempDir;

use crate::args::{GlobalArgs, RunApiClient};
use crate::commands::superseded_record::Superseded;
use crate::ui::{plural, StatusLine};

/// Resolved artifact locations for the patch pipeline. Holds the overlay
/// `TempDir` alive — sources become invalid when this is dropped.
pub(crate) struct StagedSources {
    blobs: PathBuf,
    /// Blobs read from the legacy `.socket/blob` folder ([`legacy_blobs`]),
    /// by hash: verified bytes the pipeline reads before `blobs`.
    legacy: HashMap<String, Vec<u8>>,
    /// Blobs no source holds: those of the superseded records that were
    /// let through without them ([`needing_sources`]). Empty otherwise.
    lacking: HashSet<String>,
    _stage: Option<TempDir>,
}

impl StagedSources {
    /// Borrow as the core pipeline's source set.
    pub(crate) fn as_patch_sources(&self) -> PatchSources<'_> {
        PatchSources {
            blobs_path: &self.blobs,
            mem_blobs: (!self.legacy.is_empty()).then_some(&self.legacy),
        }
    }

    /// A platform patch can also undo a source build. Keep its original
    /// blobs in the same temporary overlay as downloads for ordinary apply.
    /// Only copies that still need a failed hash report the failure.
    pub(crate) async fn stage_gem_originals(
        &mut self,
        common: &GlobalArgs,
        client: &RunApiClient,
        hashes: HashSet<String>,
    ) -> Result<HashMap<String, &'static str>, String> {
        if hashes.is_empty() || common.offline {
            return Ok(HashMap::new());
        }
        if !hashes
            .iter()
            .all(|hash| socket_patch_core::patch::apply::is_valid_blob_hash(hash))
        {
            return Err("Invalid original blob hash for a native gem build".to_string());
        }
        if self._stage.is_none() {
            let socket_dir = common.socket_dir();
            // The ordinary patch sources are already staged. If there is
            // nowhere to put optional originals, the affected copy reports
            // the staging failure at undo time and other patches still run.
            let Ok((stage, blobs)) = stage_overlay(&socket_dir).await else {
                return Ok(hashes
                    .into_iter()
                    .map(|hash| (hash, "could not be staged in a temporary directory"))
                    .collect());
            };
            let legacy_dir = socket_dir.join(LEGACY_BLOBS_DIR);
            if legacy_dir_exists(&legacy_dir).await {
                mirror_legacy(&legacy_dir, &blobs).await;
            }
            self.blobs = blobs;
            self._stage = Some(stage);
        }
        let client = common.api_client(client).await;
        let hashes: Vec<_> = hashes.into_iter().collect();
        // Replacing a damaged mirror entry by rename leaves its hardlinked
        // checkout file untouched. Never pass transport errors through to
        // the user: they can contain a URL, credentials or a response body.
        let fetched = fetch_blobs_replacing(&hashes, &self.blobs, client, None).await;
        Ok(fetched
            .results
            .into_iter()
            .filter(|result| !result.success)
            .map(|result| {
                let reason = match result.error.as_deref() {
                    Some("Blob not found on server") => {
                        "download failed (not found on the patch service)"
                    }
                    Some(e) if e.starts_with("Content hash mismatch:") => {
                        "download failed (content hash mismatch)"
                    }
                    Some(e) if e.starts_with("Failed to write blob to disk:") => {
                        "download failed (could not write the temporary file)"
                    }
                    _ => "download failed",
                };
                (result.hash, reason)
            })
            .collect())
    }

    /// Whether the run has no source for the blob `hash`: a write that
    /// needs it fails, and a dry run must say so.
    pub(crate) fn lacks(&self, hash: &str) -> bool {
        self.lacking.contains(hash)
    }

    /// The advisory for a run that read patch files from the legacy
    /// `.socket/blob` folder, `None` when it read none.
    ///
    /// `repair` is the remedy: it copies every such file. `scan` is named
    /// for another reason. It stores files only for a patch it replaces
    /// and writes nothing for one that is still current, so it does not
    /// end this advisory. But a project in that layout was set up long ago
    /// and often holds a patch that has since been replaced, and now that
    /// its `apply` runs offline this line is the only notice it gets.
    pub(crate) fn legacy_blob_dir_warning(&self) -> Option<(&'static str, String)> {
        let n = self.legacy.len();
        (n > 0).then(|| {
            (
                LEGACY_BLOB_DIR,
                format!(
                    "read {} from `.socket/{LEGACY_BLOBS_DIR}/`; socket-patch keeps patch \
                     files in `.socket/blobs/`. Run `socket-patch repair` to copy them there, then \
                     commit `.socket/blobs/`. A project set up this long ago may hold \
                     patches that have since been replaced: `socket-patch scan` updates them",
                    plural(n, "patch file", "patch files")
                ),
            )
        })
    }
}

/// Run-warning code: the run read patch files from the legacy
/// `.socket/blob` folder.
pub(crate) const LEGACY_BLOB_DIR: &str = "legacy_blob_dir";

/// The blobs of `missing` (hashes `.socket/blobs` lacks) that the legacy
/// folder `socket_dir/blob` holds, verified ([`read_legacy_blob`]). Empty,
/// after one `lstat`, for a project with no such folder.
///
/// All of them are read up front, on every run, a no-op run included: the
/// offline gate and the download plan need to know now which hashes have a
/// usable source, and only a read can tell (a file is one only when its
/// bytes hash to its name). Holding the verified bytes is also what makes
/// the bytes checked the bytes written. It replaces a download of the same
/// blobs on every run; `repair` ends it.
async fn legacy_blobs(socket_dir: &Path, missing: &HashSet<String>) -> HashMap<String, Vec<u8>> {
    let legacy_dir = socket_dir.join(LEGACY_BLOBS_DIR);
    let mut found = HashMap::new();
    if !legacy_dir_exists(&legacy_dir).await {
        return found;
    }
    for hash in missing {
        if let Some(bytes) = read_legacy_blob(&legacy_dir, hash).await {
            found.insert(hash.clone(), bytes);
        }
    }
    found
}

/// The staging outcome.
pub(crate) enum StageOutcome {
    /// Every patch has a readable source at the returned paths, but for
    /// the superseded records that were let through without one
    /// ([`StagedSources::lacks`]).
    Ready(StagedSources),
    /// Sources are unavailable (offline with missing artifacts, or downloads
    /// failed). User-facing diagnostics were already printed; the caller
    /// reports command failure.
    Unavailable,
}

/// `  - <purl>` for the first `max` purls, then `  ... and N more`.
fn format_purl_list(purls: &[&str], max: usize) -> Vec<String> {
    let mut lines: Vec<String> = purls.iter().take(max).map(|p| format!("  - {p}")).collect();
    if purls.len() > max {
        lines.push(format!("  ... and {} more", purls.len() - max));
    }
    lines
}

/// What a blob fetch did, one line per non-zero outcome (`Downloaded 2
/// blobs`, `1 blob already present locally`), plus the failures (up to
/// five, then `... and N more`).
fn format_fetch_summary(result: &FetchMissingBlobsResult) -> Vec<String> {
    if result.total == 0 {
        return vec!["All blobs are present locally.".to_string()];
    }
    let mut lines = format_fetch_successes(result);
    if result.failed > 0 {
        lines.extend(format_fetch_failures(result));
    }
    lines
}

/// The lines of [`format_fetch_summary`] for what was had: downloaded and
/// already present. None for a fetch that got nothing.
fn format_fetch_successes(result: &FetchMissingBlobsResult) -> Vec<String> {
    let mut lines = Vec::new();
    if result.downloaded > 0 {
        lines.push(format!(
            "Downloaded {}",
            plural(result.downloaded, "blob", "blobs")
        ));
    }
    if result.skipped > 0 {
        lines.push(format!(
            "{} already present locally",
            plural(result.skipped, "blob", "blobs")
        ));
    }
    lines
}

/// `Failed to download N blobs:` and the per-item reasons.
fn format_fetch_failures(result: &FetchMissingBlobsResult) -> Vec<String> {
    let mut lines = vec![format!(
        "Failed to download {}:",
        plural(result.failed, "blob", "blobs")
    )];
    let failed: Vec<_> = result.results.iter().filter(|r| !r.success).collect();
    for r in failed.iter().take(5) {
        // Chars, not bytes: the hash is an unvalidated manifest string.
        let short: String = r.hash.chars().take(12).collect();
        let err = r.error.as_deref().unwrap_or("unknown error");
        lines.push(format!("  - {short}...: {err}"));
    }
    if failed.len() > 5 {
        lines.push(format!("  ... and {} more", failed.len() - 5));
    }
    lines
}

/// The manifest PURLs with no usable local source: the `after_hash` of
/// some file the patch touches is in `missing_blobs` (absent on disk).
fn patches_without_source<'m>(
    manifest: &'m PatchManifest,
    missing_blobs: &HashSet<String>,
) -> Vec<&'m str> {
    manifest
        .patches
        .iter()
        .filter(|(_, record)| {
            record
                .files
                .values()
                .any(|f| missing_blobs.contains(&f.after_hash))
        })
        .map(|(purl, _)| purl.as_str())
        .collect()
}

/// `no_source` (records with no usable source) less the records a hosted
/// patch the lockfiles install superseded ([`Superseded::among`]).
///
/// Such a record does not stop the run. Where the package manager
/// installed the hosted patch's build, the record is skipped on that copy
/// and none of its files is read; the files of a patch that was replaced
/// are often no longer served, so asking for them failed every run of a
/// project whose packages were all in order. A copy the record still
/// applies to fails by name, and the other records are applied.
///
/// A Go record is never let through. A project's Go patch is a copy
/// under `.socket/go-patches/` that `apply` builds from the patch files
/// and wires into `go.mod`, not an installed copy it can find already
/// holding another build, so without the files there is nothing to skip
/// on. (Nor a Maven record, which is never superseded this way.)
///
/// The lockfiles are read only when a record lacks a source.
async fn needing_sources<'m>(
    no_source: Vec<&'m str>,
    manifest: &PatchManifest,
    superseded: Option<&mut Superseded<'_>>,
) -> Vec<&'m str> {
    let Some(superseded) = superseded else {
        return no_source;
    };
    let asked: Vec<&str> = no_source
        .iter()
        .copied()
        .filter(|purl| may_go_without_sources(purl))
        .collect();
    if asked.is_empty() {
        return no_source;
    }
    let tolerated = superseded.among(manifest, &asked).await;
    no_source
        .into_iter()
        .filter(|purl| !tolerated.contains_key(*purl))
        .collect()
}

/// Whether the record `purl` is of a kind [`needing_sources`] may let
/// through when a hosted patch superseded it.
fn may_go_without_sources(purl: &str) -> bool {
    Ecosystem::from_purl(purl) != Some(Ecosystem::Golang)
}

/// Mirror `src`'s files into `dst` by hardlink (copy fallback). Pre-seeds the
/// overlay tempdir with everything already cached so only the gap downloads.
async fn overlay_dir(src: &Path, dst: &Path) {
    overlay_entries(src, dst, |_| true).await;
}

/// Whether a legacy-folder entry is named for a blob hash. The pipeline
/// asks the mirror for nothing else, and the folder is the user's: with
/// the manifest outside `.socket/` it is a directory of the project.
fn is_blob_entry(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(socket_patch_core::patch::apply::is_valid_blob_hash)
}

/// [`overlay_dir`] for the files of `src` whose name `keep` accepts.
async fn overlay_entries(src: &Path, dst: &Path, keep: impl Fn(&std::ffi::OsStr) -> bool) {
    let mut entries = match tokio::fs::read_dir(src).await {
        Ok(e) => e,
        Err(_) => return,
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let file_type = match entry.file_type().await {
            Ok(t) => t,
            Err(_) => continue,
        };
        if !file_type.is_file() || !keep(&entry.file_name()) {
            continue;
        }
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if tokio::fs::metadata(&to).await.is_ok() {
            continue;
        }
        if tokio::fs::hard_link(&from, &to).await.is_err() {
            let _ = tokio::fs::copy(&from, &to).await;
        }
    }
}

async fn stage_overlay(socket_dir: &Path) -> Result<(TempDir, PathBuf), String> {
    // The pipeline reads only from the overlay; dropping `StagedSources`
    // removes it and any downloaded bytes. It sits under `.socket/`, beside
    // the cache it mirrors: the same filesystem, so the mirror hardlinks
    // instead of copying, and the place the next lock holder sweeps
    // (`sweep_stale_stage_entries`) if this run is killed before that drop
    // (nothing looks for a stage in the system temp dir). The system temp
    // dir is only the fallback for a `.socket/` that cannot hold it.
    let stage = tempfile::Builder::new()
        .prefix(&format!(
            "{}apply-blobs-",
            socket_patch_core::utils::socket_dir::STAGE_PREFIX
        ))
        .tempdir_in(socket_dir)
        .or_else(|_| tempfile::tempdir())
        .map_err(|e| e.to_string())?;
    let blobs = stage.path().join("blobs");
    tokio::fs::create_dir_all(&blobs)
        .await
        .map_err(|e| e.to_string())?;
    overlay_dir(&socket_dir.join("blobs"), &blobs).await;
    Ok((stage, blobs))
}

async fn mirror_legacy(legacy_dir: &Path, blobs: &Path) {
    let mirror = blobs.with_file_name(LEGACY_BLOBS_DIR);
    if tokio::fs::create_dir(&mirror).await.is_ok() {
        overlay_entries(legacy_dir, &mirror, is_blob_entry).await;
    }
}

/// Resolve patch sources for `manifest`: read straight from `.socket/` when
/// every blob needed is cached (or `--offline`), else stage an overlay
/// tempdir and fetch the missing blobs through the run's `client`, which
/// is built here if nothing has needed it yet. `Err` is a hard setup
/// failure (tempdir creation); `Ok(Unavailable)` is the soft "cannot
/// proceed" path with diagnostics already printed.
pub(crate) async fn stage_patch_sources(
    common: &GlobalArgs,
    manifest: &PatchManifest,
    socket_dir: &Path,
    client: &RunApiClient,
    mut superseded: Option<&mut Superseded<'_>>,
) -> Result<StageOutcome, String> {
    let quiet = common.silent || common.json;
    let socket_blobs_path = socket_dir.join("blobs");

    let mut missing_blobs = get_missing_blobs(manifest, &socket_blobs_path).await;
    // What the cache lacks and the legacy folder holds is not missing: it
    // is neither an offline failure nor a download.
    let legacy = legacy_blobs(socket_dir, &missing_blobs).await;
    missing_blobs.retain(|hash| !legacy.contains_key(hash));

    if common.offline {
        let no_source_purls = needing_sources(
            patches_without_source(manifest, &missing_blobs),
            manifest,
            superseded.as_deref_mut(),
        )
        .await;
        if !no_source_purls.is_empty() {
            // Prints even under `--silent`: an exit-1 run with zero output is
            // undiagnosable. `--json` mutes stderr; the caller's envelope is
            // the machine channel.
            if !common.json {
                let n = no_source_purls.len();
                let verb = if n == 1 { "has" } else { "have" };
                eprintln!(
                    "Error: {} {verb} no local source and --offline is set:",
                    plural(n, "patch", "patches")
                );
                for line in format_purl_list(&no_source_purls, 5) {
                    eprintln!("{line}");
                }
                eprintln!("Run `socket-patch repair` to download missing artifacts.");
            }
            return Ok(StageOutcome::Unavailable);
        }
    }

    if common.offline || missing_blobs.is_empty() {
        return Ok(StageOutcome::Ready(StagedSources {
            blobs: socket_blobs_path,
            legacy,
            // Offline, what is still missing passed the gate above.
            lacking: missing_blobs,
            _stage: None,
        }));
    }

    let (stage, blobs) = stage_overlay(socket_dir).await?;
    let mut staged = StagedSources {
        blobs,
        legacy,
        lacking: HashSet::new(),
        _stage: Some(stage),
    };

    // The legacy folder is mirrored beside the staged blobs, as it sits
    // beside the cache: that is where the pipeline looks for content an
    // earlier patch wrote (`PatchSources::legacy_blobs_path`). An entry
    // that could not be mirrored vouches for nothing, and the file it
    // would have vouched for is refused as a local edit.
    let legacy_dir = socket_dir.join(LEGACY_BLOBS_DIR);
    if legacy_dir_exists(&legacy_dir).await {
        mirror_legacy(&legacy_dir, &staged.blobs).await;
    }

    // The first point this run needs the network: the client's advisories
    // print here, ahead of the status line, and not at all on a run that
    // found every blob cached.
    let client = common.api_client(client).await;
    let mut status = StatusLine::stderr(common.json, common.silent);
    status.set("Downloading missing patch artifacts...");
    // What the overlay lacks, less the legacy folder's blobs: those are
    // absent from the overlay too, and are not downloads.
    let mut to_fetch = get_missing_blobs(manifest, &staged.blobs).await;
    to_fetch.retain(|hash| !staged.legacy.contains_key(hash));
    let to_fetch: Vec<String> = to_fetch.into_iter().collect();
    let fetch_result = fetch_blobs_replacing(&to_fetch, &staged.blobs, client, None).await;
    status.finish();

    // Download failures only matter per patch: bail iff some patch is left
    // with no usable source at the staged path — the same coverage rule as
    // the offline gate.
    let mut stops_run = false;
    if fetch_result.failed > 0 {
        let mut missing_blobs = get_missing_blobs(manifest, &staged.blobs).await;
        missing_blobs.retain(|hash| !staged.legacy.contains_key(hash));
        let no_source_purls = needing_sources(
            patches_without_source(manifest, &missing_blobs),
            manifest,
            superseded,
        )
        .await;
        stops_run = !no_source_purls.is_empty();
        if !stops_run {
            staged.lacking = missing_blobs;
        }
    }
    if !quiet {
        // A run that goes on without the files it could not get (those of
        // superseded records) does not list them: the record's skip, or
        // the failure of a copy that needed one, says what matters, and a
        // patch that was replaced fails this download on every run.
        let lines = if fetch_result.failed > 0 && !stops_run {
            format_fetch_successes(&fetch_result)
        } else {
            format_fetch_summary(&fetch_result)
        };
        for line in lines {
            eprintln!("{line}");
        }
    }
    if stops_run {
        // An error, so it prints even under --silent, with the per-blob
        // reasons the quiet summary above held back.
        if !common.json {
            if quiet {
                for line in format_fetch_failures(&fetch_result) {
                    eprintln!("{line}");
                }
            }
            eprintln!("Error: Some patch artifacts could not be downloaded; cannot apply patches.");
        }
        return Ok(StageOutcome::Unavailable);
    }

    Ok(StageOutcome::Ready(staged))
}

#[cfg(test)]
mod tests {
    use super::*;

    use socket_patch_core::manifest::schema::{PatchFileInfo, PatchRecord};
    use std::collections::HashMap;

    const UUID: &str = "11111111-1111-4111-8111-111111111111";
    // 64 ascii-hex, the shape `is_valid_blob_hash` accepts.
    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn manifest_with_one_patch() -> PatchManifest {
        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: "b".repeat(64),
                after_hash: HASH.to_string(),
                mode: None,
            },
        );
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/left-pad@1.3.0".to_string(),
            PatchRecord {
                uuid: UUID.to_string(),
                exported_at: "2026-01-01T00:00:00Z".to_string(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: "MIT".to_string(),
                tier: "free".to_string(),
            },
        );
        manifest
    }

    /// A Go record always needs its patch files: its patched copy is
    /// built from them.
    #[test]
    fn a_go_record_never_goes_without_its_sources() {
        assert!(!may_go_without_sources(
            "pkg:golang/github.com/gin-gonic/gin@v1.9.1"
        ));
        assert!(may_go_without_sources("pkg:npm/left-pad@1.3.0"));
        assert!(may_go_without_sources("pkg:gem/rack@3.1.0?platform=ruby"));
    }

    fn offline_args() -> GlobalArgs {
        GlobalArgs {
            offline: true,
            silent: true,
            ..GlobalArgs::default()
        }
    }

    /// Everything cached, online or offline → read `.socket/` in place: no
    /// overlay tempdir, the blobs path is the persistent cache itself, and
    /// the run's API client is never built (CA-P01: no config read, no
    /// advisory, no org lookup for a stage that fetches nothing).
    #[tokio::test]
    async fn stage_reads_socket_dir_in_place_when_fully_cached() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_dir = tmp.path().join(".socket");
        std::fs::create_dir_all(socket_dir.join("blobs")).unwrap();
        std::fs::write(socket_dir.join("blobs").join(HASH), b"patched").unwrap();

        for offline in [true, false] {
            let args = GlobalArgs {
                offline,
                ..offline_args()
            };
            let client = RunApiClient::new();
            let outcome = stage_patch_sources(
                &args,
                &manifest_with_one_patch(),
                &socket_dir,
                &client,
                None,
            )
            .await
            .expect("no hard failure");
            let StageOutcome::Ready(staged) = outcome else {
                panic!("fully-cached staging must be Ready (offline: {offline})");
            };
            assert!(staged._stage.is_none(), "no overlay when nothing to fetch");
            assert_eq!(staged.blobs, socket_dir.join("blobs"));
            assert!(
                !client.initialized(),
                "nothing to fetch must build no API client (offline: {offline})"
            );
        }
    }

    #[tokio::test]
    async fn gem_originals_validate_before_staging_or_building_a_client() {
        let tmp = tempfile::tempdir().unwrap();
        let args = GlobalArgs {
            cwd: tmp.path().to_owned(),
            offline: false,
            ..offline_args()
        };
        let client = RunApiClient::new();
        let mut staged = StagedSources {
            blobs: args.socket_dir().join("blobs"),
            legacy: HashMap::new(),
            lacking: HashSet::new(),
            _stage: None,
        };
        let invalid = HashSet::from(["../not-a-hash".to_owned()]);
        assert!(staged
            .stage_gem_originals(&args, &client, invalid)
            .await
            .is_err());
        staged
            .stage_gem_originals(&args, &client, HashSet::new())
            .await
            .unwrap();
        assert!(staged._stage.is_none());
        assert!(!client.initialized());
        assert!(!args.socket_dir().exists());
    }

    /// Offline with no usable source → Unavailable, and the read-only
    /// contract holds: staging must not create or write `.socket/`.
    #[tokio::test]
    async fn stage_offline_with_missing_sources_is_unavailable_and_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_dir = tmp.path().join(".socket");

        let client = RunApiClient::new();
        let outcome = stage_patch_sources(
            &offline_args(),
            &manifest_with_one_patch(),
            &socket_dir,
            &client,
            None,
        )
        .await
        .expect("no hard failure");
        assert!(
            matches!(outcome, StageOutcome::Unavailable),
            "offline + no local source must be Unavailable"
        );
        assert!(!client.initialized(), "offline builds no API client");
        assert!(
            !socket_dir.exists(),
            "the stager is read-only against .socket/ — it must not create it"
        );
    }

    /// A manifest with one patch of one file whose patched bytes are
    /// `after`, and that blob's hash.
    fn manifest_for(after: &[u8]) -> (PatchManifest, String) {
        let hash = socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes(after);
        let mut manifest = manifest_with_one_patch();
        for record in manifest.patches.values_mut() {
            for file in record.files.values_mut() {
                file.after_hash = hash.clone();
            }
        }
        (manifest, hash)
    }

    /// A blob `.socket/blobs` lacks and `.socket/blob` holds is a source:
    /// offline or online, the run is Ready with the bytes in memory, no
    /// overlay, no API client, and nothing written under `.socket/`.
    #[tokio::test]
    async fn stage_reads_a_missing_blob_from_the_legacy_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_dir = tmp.path().join(".socket");
        let legacy = socket_dir.join("blob");
        std::fs::create_dir_all(&legacy).unwrap();
        let (manifest, hash) = manifest_for(b"patched");
        std::fs::write(legacy.join(&hash), b"patched").unwrap();

        for offline in [true, false] {
            let args = GlobalArgs {
                offline,
                ..offline_args()
            };
            let client = RunApiClient::new();
            let outcome = stage_patch_sources(&args, &manifest, &socket_dir, &client, None)
                .await
                .expect("no hard failure");
            let StageOutcome::Ready(staged) = outcome else {
                panic!("a legacy blob is a source (offline: {offline})");
            };
            assert!(staged._stage.is_none(), "nothing to download, no overlay");
            assert!(!client.initialized(), "nothing to download, no client");
            let sources = staged.as_patch_sources();
            assert_eq!(
                sources
                    .mem_blobs
                    .and_then(|m| m.get(&hash))
                    .map(Vec::as_slice),
                Some(&b"patched"[..])
            );
            let (code, detail) = staged.legacy_blob_dir_warning().expect("advisory");
            assert_eq!(code, "legacy_blob_dir");
            assert_eq!(
                detail,
                "read 1 patch file from `.socket/blob/`; socket-patch keeps patch files in \
                 `.socket/blobs/`. Run `socket-patch repair` to copy them there, then commit \
                 `.socket/blobs/`. A project set up this long ago may hold patches that have \
                 since been replaced: `socket-patch scan` updates them"
            );
            assert!(!socket_dir.join("blobs").exists(), "apply writes no cache");
        }
    }

    /// A legacy file that does not hash to its name is no source: offline
    /// the run is Unavailable, as without the folder. And a run with every
    /// blob cached never reads the folder (no advisory).
    #[tokio::test]
    async fn stage_ignores_a_corrupt_legacy_blob_and_an_unneeded_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_dir = tmp.path().join(".socket");
        let legacy = socket_dir.join("blob");
        std::fs::create_dir_all(&legacy).unwrap();
        let (manifest, hash) = manifest_for(b"patched");
        std::fs::write(legacy.join(&hash), b"patched\r\n").unwrap();

        let client = RunApiClient::new();
        let outcome = stage_patch_sources(&offline_args(), &manifest, &socket_dir, &client, None)
            .await
            .expect("no hard failure");
        assert!(matches!(outcome, StageOutcome::Unavailable));

        std::fs::write(legacy.join(&hash), b"patched").unwrap();
        std::fs::create_dir_all(socket_dir.join("blobs")).unwrap();
        std::fs::write(socket_dir.join("blobs").join(&hash), b"patched").unwrap();
        let outcome = stage_patch_sources(&offline_args(), &manifest, &socket_dir, &client, None)
            .await
            .expect("no hard failure");
        let StageOutcome::Ready(staged) = outcome else {
            panic!("cached");
        };
        assert!(staged.as_patch_sources().mem_blobs.is_none());
        assert!(staged.legacy_blob_dir_warning().is_none());
    }

    /// The legacy folder covers one of a patch's two files: only the other
    /// is asked of the server, and when that fails the patch still has no
    /// whole source.
    #[tokio::test]
    async fn stage_downloads_only_what_the_legacy_folder_lacks() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_dir = tmp.path().join(".socket");
        let legacy = socket_dir.join("blob");
        std::fs::create_dir_all(&legacy).unwrap();
        let (mut manifest, hash) = manifest_for(b"patched");
        std::fs::write(legacy.join(&hash), b"patched").unwrap();
        for record in manifest.patches.values_mut() {
            record.files.insert(
                "other.js".to_string(),
                PatchFileInfo {
                    before_hash: "b".repeat(64),
                    after_hash: "c".repeat(64),
                    mode: None,
                },
            );
        }

        let args = dead_endpoint_args();
        let client = RunApiClient::new();
        let outcome = stage_patch_sources(&args, &manifest, &socket_dir, &client, None)
            .await
            .expect("no hard failure");
        assert!(matches!(outcome, StageOutcome::Unavailable));
        assert!(client.initialized(), "the uncovered blob is a download");
    }

    /// GlobalArgs wired to a guaranteed-unreachable API endpoint: explicit
    /// token + org overrides keep client construction network-free, and the
    /// URL points at a port that was just bound and released, so every fetch
    /// fails fast with connection-refused.
    fn dead_endpoint_args() -> GlobalArgs {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        GlobalArgs {
            silent: true,
            api_url: Some(format!("http://127.0.0.1:{port}")),
            api_token: Some(format!("sktsec_{}_api", "x".repeat(44))),
            org: Some("test-org".to_string()),
            ..GlobalArgs::default()
        }
    }

    /// Overshoot guard for the per-patch coverage gate: with no local source
    /// at all, failed downloads must still yield Unavailable.
    #[tokio::test]
    async fn stage_online_fetch_failure_with_no_local_source_is_unavailable() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_dir = tmp.path().join(".socket");

        let args = dead_endpoint_args();
        let client = RunApiClient::new();
        let outcome = stage_patch_sources(
            &args,
            &manifest_with_one_patch(),
            &socket_dir,
            &client,
            None,
        )
        .await
        .expect("no hard failure");
        assert!(
            matches!(outcome, StageOutcome::Unavailable),
            "no source anywhere + failed downloads must be Unavailable"
        );
        assert!(
            client.initialized(),
            "the download is what builds the run's API client"
        );
    }

    /// `overlay_dir` mirrors regular files only, and never clobbers a file
    /// already present at the destination.
    #[tokio::test]
    async fn overlay_dir_mirrors_files_skips_dirs_and_existing() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        std::fs::create_dir_all(src.join("subdir")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("a"), b"from-src").unwrap();
        std::fs::write(src.join("b"), b"from-src").unwrap();
        std::fs::write(dst.join("b"), b"already-there").unwrap();

        overlay_dir(&src, &dst).await;

        assert_eq!(std::fs::read(dst.join("a")).unwrap(), b"from-src");
        assert_eq!(
            std::fs::read(dst.join("b")).unwrap(),
            b"already-there",
            "existing destination files are never overwritten"
        );
        assert!(!dst.join("subdir").exists(), "directories are not mirrored");
    }

    /// The hardlink-failure copy fallback — the PRIMARY mirror path when
    /// `.socket/` and the overlay tempdir sit on different filesystems
    /// (EXDEV; e.g. tmpfs /tmp on Linux). Same-volume tempdirs always
    /// hardlink, so force the arm deterministically: a DANGLING symlink at
    /// the destination makes `metadata` err (follows the link — the
    /// existing-file skip does not fire), makes `hard_link` fail (the link
    /// occupies the path), and lets `copy` succeed by writing THROUGH the
    /// link into its target.
    #[cfg(unix)]
    #[tokio::test]
    async fn overlay_dir_falls_back_to_copy_when_hardlink_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("a"), b"from-src").unwrap();
        // Dangling link: the target does not exist yet.
        let resolved = tmp.path().join("resolved");
        std::os::unix::fs::symlink(&resolved, dst.join("a")).unwrap();

        overlay_dir(&src, &dst).await;

        // hard_link never replaces an occupied path, so the entry must
        // still be the symlink — the bytes can only have arrived via the
        // copy arm.
        assert!(
            dst.join("a")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink(),
            "the destination entry stays a symlink (hard_link cannot have run)"
        );
        assert_eq!(
            std::fs::read(dst.join("a")).unwrap(),
            b"from-src",
            "the mirrored bytes are readable at the destination path"
        );
        assert_eq!(
            std::fs::read(&resolved).unwrap(),
            b"from-src",
            "proof the copy arm ran: only a write-through-the-link copy \
             creates the link target"
        );
    }

    /// The legacy folder's mirror takes the entries named for a blob hash
    /// and leaves the rest of the folder where it is.
    #[tokio::test]
    async fn the_legacy_mirror_takes_only_entries_named_for_a_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("blob");
        let dst = tmp.path().join("mirror");
        std::fs::create_dir_all(src.join("b".repeat(64))).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join(HASH), b"a patch file").unwrap();
        std::fs::write(src.join("README.md"), b"not a patch file").unwrap();
        std::fs::write(src.join(&HASH[..63]), b"not a blob name").unwrap();

        overlay_entries(&src, &dst, is_blob_entry).await;

        let mirrored: Vec<_> = std::fs::read_dir(&dst)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(mirrored, [HASH]);
        assert_eq!(std::fs::read(dst.join(HASH)).unwrap(), b"a patch file");
    }
}

/// Exact-string tests for the staging progress / error lines.
#[cfg(test)]
mod ui_format_tests {
    use super::*;
    use socket_patch_core::api::blob_fetcher::BlobFetchResult;

    fn result(
        downloaded: usize,
        skipped: usize,
        failures: &[(&str, &str)],
    ) -> FetchMissingBlobsResult {
        let mut results: Vec<BlobFetchResult> = failures
            .iter()
            .map(|(hash, err)| BlobFetchResult {
                hash: hash.to_string(),
                success: false,
                error: Some(err.to_string()),
            })
            .collect();
        results.push(BlobFetchResult {
            hash: "ok".into(),
            success: true,
            error: None,
        });
        FetchMissingBlobsResult {
            total: downloaded + skipped + failures.len(),
            downloaded,
            failed: failures.len(),
            skipped,
            results,
        }
    }

    #[test]
    fn fetch_summary_uses_plurals() {
        assert_eq!(
            format_fetch_summary(&result(0, 0, &[])),
            vec!["All blobs are present locally."]
        );
        assert_eq!(
            format_fetch_summary(&result(1, 0, &[])),
            vec!["Downloaded 1 blob"]
        );
        assert_eq!(
            format_fetch_summary(&result(7, 1, &[])),
            vec!["Downloaded 7 blobs", "1 blob already present locally"]
        );
    }

    #[test]
    fn fetch_summary_failures_are_capped() {
        let fails: Vec<(String, String)> = (0..7)
            .map(|i| (format!("{i}{}", "a".repeat(20)), "404".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = fails
            .iter()
            .map(|(h, e)| (h.as_str(), e.as_str()))
            .collect();
        let r = result(1, 0, &refs);
        let lines = format_fetch_summary(&r);
        assert_eq!(lines[0], "Downloaded 1 blob");
        assert_eq!(lines[1], "Failed to download 7 blobs:");
        assert_eq!(lines[2], "  - 0aaaaaaaaaaa...: 404");
        assert_eq!(lines.last().unwrap(), "  ... and 2 more");
        assert_eq!(lines.len(), 1 + 1 + 5 + 1);
        // A multibyte hash is cut by chars, never mid-byte.
        let r = result(0, 0, &[("é".repeat(20).as_str(), "boom")]);
        assert_eq!(
            format_fetch_failures(&r),
            vec![
                "Failed to download 1 blob:".to_string(),
                format!("  - {}...: boom", "é".repeat(12))
            ]
        );
    }

    #[test]
    fn purl_list_caps_at_max_with_remainder() {
        assert!(format_purl_list(&[], 5).is_empty());
        assert_eq!(
            format_purl_list(&["pkg:npm/a@1"], 5),
            vec!["  - pkg:npm/a@1"]
        );
        let many = ["a", "b", "c", "d", "e", "f", "g"];
        let lines = format_purl_list(&many, 5);
        assert_eq!(lines.len(), 6);
        assert_eq!(lines[4], "  - e");
        assert_eq!(lines[5], "  ... and 2 more");
        assert_eq!(format_purl_list(&many[..5], 5).len(), 5);
    }
}
