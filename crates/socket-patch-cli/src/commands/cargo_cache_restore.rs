//! Putting the registry cache copy of a vendored crate back on its
//! original files before the crate's vendored state is undone (#2658).
//!
//! Agent mode patches a crate in cargo's shared registry cache
//! (`$CARGO_HOME/registry/src`). Vendoring the crate afterwards moves the
//! patch record from the manifest to the vendor ledger entry and never
//! touches that copy, and cargo never unpacks the crate again. Once the
//! entry is gone nothing records the patch, while every project on the
//! machine that builds the crate from the registry still compiles it. So
//! the entry's record restores the copy first.
//!
//! The rules are those of `rollback`'s in-place restore of a Cargo record:
//! the copies are the ones [`find_cargo_copies`] locates, only a copy that
//! holds the record's patched bytes is written, and a before-blob that is
//! not in `.socket/blobs` is downloaded.

use std::collections::HashSet;
use std::path::PathBuf;

use socket_patch_core::api::blob_fetcher::fetch_blobs_by_hash;
use socket_patch_core::manifest::schema::PatchRecord;
use socket_patch_core::patch::rollback::{
    rollback_package_patch, verify_file_rollback, VerifyRollbackStatus,
};
use socket_patch_core::utils::cargo_build_cache;
use socket_patch_core::vendor::VendorWarning;

use crate::args::{GlobalArgs, RunApiClient};
use crate::ecosystem_dispatch::find_cargo_copies;

/// The `--json` note of a registry cache copy a vendored unwind restored;
/// a human run prints a progress line instead.
pub(crate) const RESTORED: &str = "cargo_cache_copy_restored";
/// The same on a dry run: the copy a wet unwind would restore.
pub(crate) const WOULD_RESTORE: &str = "cargo_cache_copy_would_restore";

/// What [`restore`] restored, or on a dry run would restore.
#[derive(Default)]
pub(crate) struct Restored {
    /// Files put back on their original bytes, over every copy.
    files: usize,
    /// The copies written.
    copies: Vec<PathBuf>,
    /// Compiled copies of the crate that could not be invalidated
    /// (`cargo_build_cache_stale`).
    pub(crate) stale_builds: Vec<VendorWarning>,
}

impl Restored {
    fn copies(&self) -> String {
        let shown: Vec<String> = self
            .copies
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        shown.join(", ")
    }

    fn files(&self) -> &'static str {
        if self.files == 1 {
            "file"
        } else {
            "files"
        }
    }

    /// What a human run prints after its own line for the entry.
    pub(crate) fn line(&self, purl: &str, dry_run: bool) -> String {
        format!(
            "{} the original {} of {purl} in cargo's registry cache ({}): agent mode \
             patched that copy before the crate was vendored",
            if dry_run { "Would restore" } else { "Restored" },
            self.files(),
            self.copies()
        )
    }

    /// The `--json` note. Its detail starts with the purl it is about.
    pub(crate) fn note(&self, purl: &str, dry_run: bool) -> VendorWarning {
        let (code, verb) = if dry_run {
            (WOULD_RESTORE, "a wet run would restore")
        } else {
            (RESTORED, "restored")
        };
        VendorWarning::new(
            code,
            format!(
                "{purl}: {verb} the original {} of the copy in cargo's registry cache ({}), \
                 which agent mode patched before the crate was vendored",
                self.files(),
                self.copies()
            ),
        )
    }
}

/// Restore every registry cache copy of the crate `purl` that holds the
/// patched bytes of `record`.
///
/// `Ok(None)` when no copy holds them: the crate is not unpacked, or its
/// copies are original or hold other bytes. `Err` when a patched copy
/// could not be restored; the message names the copy and what to do. A
/// before-blob this call downloads is deleted again, restored or not: the
/// caller is about to drop the last record that names it. `dry_run` writes
/// and downloads nothing.
pub(crate) async fn restore(
    common: &GlobalArgs,
    purl: &str,
    record: &PatchRecord,
    dry_run: bool,
    api_client: &RunApiClient,
) -> Result<Option<Restored>, String> {
    let blobs = common.socket_dir().join("blobs");
    let copies = find_cargo_copies(vec![purl.to_string()], &common.crawler_options(), true)
        .await
        .remove(purl)
        .unwrap_or_default();

    // A copy is patched when a file of it is at the record's patched
    // bytes, or cannot be read to tell (fail closed, as `scan --prune`
    // judges it).
    let mut restored = Restored::default();
    let mut missing: HashSet<String> = HashSet::new();
    for copy in copies {
        let mut patched = 0;
        for (file, info) in &record.files {
            let verified = verify_file_rollback(&copy, file, info, &blobs).await;
            match verified.status {
                VerifyRollbackStatus::Ready => patched += 1,
                VerifyRollbackStatus::MissingBlob => {
                    patched += 1;
                    missing.insert(info.before_hash.clone());
                }
                VerifyRollbackStatus::NotFound if !verified.is_absent() => patched += 1,
                VerifyRollbackStatus::NotFound
                | VerifyRollbackStatus::AlreadyOriginal
                | VerifyRollbackStatus::HashMismatch => {}
            }
        }
        if patched > 0 {
            restored.files += patched;
            restored.copies.push(copy);
        }
    }
    if restored.copies.is_empty() {
        return Ok(None);
    }
    if dry_run {
        return Ok(Some(restored));
    }

    let unrestored = |why: &str| {
        format!(
            "the copy of {purl} in cargo's registry cache ({}) still carries the patch and \
             could not be restored: {why}. The vendored state was left untouched. Fix that \
             and run this again, or delete the copy: cargo unpacks the crate again on the \
             next build",
            restored.copies()
        )
    };
    let had_blobs_dir = tokio::fs::metadata(&blobs).await.is_ok();
    let outcome = async {
        if !missing.is_empty() {
            if common.offline {
                return Err(unrestored(
                    "its original files are not in .socket/blobs and --offline prevents \
                     downloading them",
                ));
            }
            let client = common.api_client(api_client).await;
            let fetched = fetch_blobs_by_hash(&missing, &blobs, client, None).await;
            for hash in &missing {
                if tokio::fs::metadata(blobs.join(hash)).await.is_err() {
                    let why = fetched
                        .results
                        .iter()
                        .find(|r| &r.hash == hash)
                        .and_then(|r| r.error.clone())
                        .unwrap_or_else(|| "download failed".to_string());
                    return Err(unrestored(&format!(
                        "the original file {hash} could not be downloaded ({why})"
                    )));
                }
            }
        }
        let mut files = 0;
        for copy in &restored.copies {
            let result = rollback_package_patch(
                common.read_scope(),
                purl,
                copy,
                &record.files,
                &blobs,
                false,
            )
            .await;
            if !result.success {
                return Err(unrestored(
                    result.error.as_deref().unwrap_or("the restore failed"),
                ));
            }
            files += result.files_rolled_back.len();
        }
        Ok(files)
    }
    .await;
    for hash in &missing {
        let _ = tokio::fs::remove_file(blobs.join(hash)).await;
    }
    if !had_blobs_dir {
        // Only if the downloads were all it held.
        let _ = tokio::fs::remove_dir(&blobs).await;
    }
    restored.files = outcome?;
    // This project's compiled copies of the crate still hold the patched
    // code cargo keyed on the package id, as after a `rollback` (#387).
    restored.stale_builds =
        cargo_build_cache::invalidate_project(common.read_scope(), &common.cwd, [purl])
            .into_iter()
            .map(|(_, detail)| VendorWarning::new(cargo_build_cache::STALE_WARNING, detail))
            .collect();
    Ok(Some(restored))
}
