//! Putting the registry cache copy of a vendored crate back on its
//! original files before the crate's vendored state is undone (#2658).
//!
//! Agent mode patches a crate in cargo's shared registry cache
//! (`$CARGO_HOME/registry/src`). Vendoring the same patch moves its record
//! from the manifest to the ledger and leaves that copy in place. Once the
//! entry is gone nothing records the patch, while every project on the
//! machine that builds the crate from the registry still compiles it. So
//! the record restores the copy before replacement or undo.
//!
//! Check crates.io indexes and a configured directory source. A ledger
//! record cannot identify a mirror by its cache directory. When no
//! crates.io copy exists, check other registries for matching bytes but
//! never write to them. The copy agent mode patches behind a registry
//! mirror beside the crates.io ones (the crates.io crate by its archive,
//! or a copy whose archive is gone) is checked the same way, whatever
//! else the cache holds. Only an
//! identified copy that holds the record's patched bytes is written, and a
//! before-blob that is not in `.socket/blobs` is downloaded. The bytes are
//! the whole test: a
//! copy another project's agent run patched with the same patch is restored
//! too, as that project's own `rollback` would restore it for this one.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use socket_patch_core::api::blob_fetcher::fetch_blobs_by_hash;
use socket_patch_core::crawlers::cargo_crawler::is_crates_io_index;
use socket_patch_core::manifest::schema::PatchRecord;
use socket_patch_core::patch::apply::is_valid_blob_hash;
use socket_patch_core::patch::rollback::{
    rollback_package_patch, verify_file_rollback, VerifyRollbackStatus,
};
use socket_patch_core::patch::shared_store::{shared_store_of, SharedStoreKind, ROLL_BACK_ACTION};
use socket_patch_core::utils::cargo_build_cache;
use socket_patch_core::vendor::VendorWarning;

use crate::args::{GlobalArgs, RunApiClient};

/// The `--json` note of a registry cache copy a vendored unwind restored;
/// a human run prints a progress line instead.
pub(crate) const RESTORED: &str = "cargo_cache_copy_restored";
/// The same on a dry run: the copy a wet unwind would restore.
pub(crate) const WOULD_RESTORE: &str = "cargo_cache_copy_would_restore";

/// Which copies in another registry's directory of the cache [`restore`]
/// judges, when no crates.io copy of the crate exists. (With or without
/// one, it judges the copy of the crates.io crate that a project behind
/// a registry mirror builds.)
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OtherRegistries {
    /// Every one: a copy that holds the record's patched bytes blocks the
    /// restore, since the record cannot say which registry agent mode
    /// patched.
    Judged,
    /// Only where the project's cargo config replaces crates.io with
    /// another registry, or may (a config above the checkout, a global
    /// run): agent mode patched a copy there. Elsewhere it patched a
    /// crates.io copy, and a copy in another registry's directory is not
    /// the record's. For a caller that keeps a hosted pin of the crate,
    /// whose own copy sits in such a directory and can hold the very bytes
    /// the record names (the record of the patch the lockfile pinned
    /// before, a patch republished under a new id).
    JudgedBehindAMirror,
}

impl OtherRegistries {
    async fn judged(self, common: &GlobalArgs) -> bool {
        self == Self::Judged
            || common.global
            || socket_patch_core::vendor::cargo_config::config_above_repo(&common.cwd).is_some()
            || socket_patch_core::crawlers::CargoCrawler::new()
                .crates_io_is_mirrored(&common.cwd)
                .await
    }
}

#[derive(Clone, Copy)]
enum Source {
    Registry,
    UnverifiedRegistry,
    Directory,
    Prefix,
}

struct CargoCopy {
    path: PathBuf,
    source: Source,
}

impl CargoCopy {
    fn location(&self) -> String {
        let source = match self.source {
            Source::Registry => "cargo's registry cache",
            Source::UnverifiedRegistry => "an unverified Cargo registry",
            Source::Directory => "the Cargo directory source",
            Source::Prefix => "the supplied Cargo source",
        };
        format!("{source} ({})", self.path.display())
    }
}

fn remedy(copies: &[CargoCopy]) -> &'static str {
    if copies.iter().all(|c| matches!(c.source, Source::Registry)) {
        "Fix the problem and retry, or save any local changes and move the affected cache copy aside. Cargo unpacks it again on the next build."
    } else {
        "Save any local changes, restore the affected files from the original source and retry."
    }
}

/// What [`restore`] restored, or on a dry run would restore.
#[derive(Default)]
pub(crate) struct Restored {
    /// Files put back on their original bytes, over every copy.
    files: usize,
    /// The copies written.
    copies: Vec<CargoCopy>,
    /// Warnings from file restoration and compiled crate invalidation.
    pub(crate) advisories: Vec<VendorWarning>,
    /// Integrity files resynced by the rollback engine.
    sidecars: Vec<String>,
}

impl Restored {
    /// Scan and get carry both kinds of Cargo handoff on the same channel.
    pub(crate) fn report_handoff(
        self,
        common: &GlobalArgs,
        env: &mut crate::json_envelope::Envelope,
        purl: &str,
    ) {
        if common.json {
            env.warn(RESTORED, self.note(purl, false).detail);
        } else if !common.silent {
            println!("{}", self.line(purl, false));
        }
        for warning in self.advisories {
            let warning = crate::json_envelope::RunWarning::new(warning.code, warning.detail);
            if !common.json && !common.silent {
                eprintln!("Warning: {}", warning.detail);
            }
            env.warnings.push(warning);
        }
    }

    pub(crate) fn copies(&self) -> String {
        let shown: Vec<String> = self.copies.iter().map(CargoCopy::location).collect();
        let mut summary = shown.join(", ");
        if !self.sidecars.is_empty() {
            summary.push_str(&format!("; resynced {}", self.sidecars.join(", ")));
        }
        summary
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
            "{} the original {} of {purl} in {}: that copy {} the patched {}",
            if dry_run { "Would restore" } else { "Restored" },
            self.files(),
            self.copies(),
            if dry_run { "holds" } else { "held" },
            self.files()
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
                "{purl}: {verb} the original {} in {}, which {} the patched {}",
                self.files(),
                self.copies(),
                if dry_run { "holds" } else { "held" },
                self.files()
            ),
        )
    }
}

/// An undo can outlive Cargo.toml or Cargo.lock. Always check the registry,
/// including when a configured directory source now shadows the cache.
/// Do not treat a failed listing as proof that no copy exists.
async fn recorded_copies(
    common: &GlobalArgs,
    purl: &str,
    others: OtherRegistries,
) -> std::io::Result<Vec<CargoCopy>> {
    use socket_patch_core::crawlers::CargoCrawler;
    use socket_patch_core::utils::cargo_home::cargo_home;
    use std::io::{Error, ErrorKind};
    let crawler = CargoCrawler::new();
    let mut roots = BTreeMap::new();
    let mut other_indexes = Vec::new();
    if let Some(prefix) = &common.global_prefix {
        roots.insert(prefix.clone(), Source::Prefix);
    } else {
        // An outside config makes the directory-source chain uncertain.
        // The crates.io cache is independent of that chain.
        if !common.global
            && socket_patch_core::vendor::cargo_config::config_above_repo(&common.cwd).is_none()
        {
            if let Some(source) = crawler.directory_source(&common.cwd).await {
                roots.insert(source, Source::Directory);
            }
        }
        let home = cargo_home().ok_or_else(|| {
            Error::other(
                "cannot locate Cargo home. Set CARGO_HOME to the Cargo home directory and retry",
            )
        })?;
        let src = home.join("registry/src");
        let unreadable = |e: std::io::Error| {
            Error::other(format!(
                "cannot list {}: {e}. Restore access to this registry directory and retry",
                src.display()
            ))
        };
        match tokio::fs::read_dir(&src).await {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(unreadable(e)),
            Ok(mut indexes) => {
                while let Some(index) = indexes.next_entry().await.map_err(unreadable)? {
                    let path = index.path();
                    if is_crates_io_index(&path) {
                        let kind = index.file_type().await.map_err(unreadable)?;
                        if kind.is_symlink() {
                            return Err(Error::other(format!(
                                "expected a registry directory at {}. Replace the link with the registry directory and retry",
                                path.display()
                            )));
                        }
                        if kind.is_dir() {
                            roots.entry(path).or_insert(Source::Registry);
                        }
                    } else if tokio::fs::metadata(&path)
                        .await
                        .is_ok_and(|meta| meta.is_dir())
                    {
                        // A linked directory as well: the lookups agent
                        // mode patches by follow the link, and nothing
                        // here writes another registry's copy.
                        other_indexes.push(path);
                    }
                }
            }
        }
    }
    let mut copies = Vec::new();
    for (root, source) in roots {
        if let Some(path) = crawler.recorded_copy(&root, purl).await? {
            copies.push(CargoCopy { path, source });
        }
    }
    // Agent mode can pick the first registry match if no crates.io
    // copy exists. Listing order cannot tell us which copy it chose.
    let first_found =
        !copies.iter().any(|c| matches!(c.source, Source::Registry)) && others.judged(common).await;
    // Behind a registry mirror or a local registry it also patches the
    // copy that is the crates.io crate, beside any crates.io copy
    // (#2909). Each judged copy can fail the restore, so a directory is
    // read only when it holds a copy agent mode patches there.
    let mirror = crawler.crates_io_mirror(&common.crawler_options()).await;
    for root in other_indexes {
        // Any other directory's copy is none of the record's, readable
        // or not.
        let patched_there = match &mirror {
            Some(mirror) if !first_found => mirror.holds_crates_io_crate(purl, &root).await,
            _ => false,
        };
        if !first_found && !patched_there {
            continue;
        }
        // A copy that cannot be read is no proof that the patch is
        // gone, here as in the crates.io directories above.
        if let Some(path) = crawler.recorded_copy(&root, purl).await? {
            copies.push(CargoCopy {
                path,
                source: Source::UnverifiedRegistry,
            });
        }
    }
    Ok(copies)
}

/// Restore every identified copy of the crate `purl` that holds the
/// patched bytes of `record`.
///
/// `Ok(None)` when no copy holds them: the crate is not unpacked, or its
/// copies are original or hold other bytes. `Err` when a patched copy
/// could not be restored; the message names the copy and what to do. A
/// before-blob this call downloads is deleted again, restored or not: the
/// caller is about to drop the last record that names it. The exception is
/// a copy restored before a later one failed: the entry stays, and the
/// blobs stay for its retry. `dry_run` writes and downloads nothing, and
/// fails where a wet run is known to. `others`: see [`OtherRegistries`].
pub(crate) async fn restore(
    common: &GlobalArgs,
    purl: &str,
    record: &PatchRecord,
    dry_run: bool,
    api_client: &RunApiClient,
    others: OtherRegistries,
) -> Result<Option<Restored>, String> {
    if record.files.is_empty() {
        return Ok(None);
    }
    let blobs = common.socket_dir().join("blobs");
    let copies = recorded_copies(common, purl, others)
        .await
        .map_err(|e| format!("could not check the Cargo copies of {purl}: {e}"))?;

    let mut restored = Restored::default();
    // The before-blobs a patched file needs that `.socket/blobs` does not
    // hold, and a before-hash of such a file that names no blob at all.
    let mut missing: HashSet<String> = HashSet::new();
    let mut unusable: Option<String> = None;
    let mut recheck = Vec::new();
    for copy in copies {
        let mut patched = 0;
        let mut blocked = None;
        for (file, info) in &record.files {
            let verified = verify_file_rollback(&copy.path, file, info, &blobs).await;
            if matches!(copy.source, Source::UnverifiedRegistry) {
                if matches!(verified.status, VerifyRollbackStatus::Ready)
                    || (verified.status == VerifyRollbackStatus::MissingBlob
                        && verified.current_hash.as_deref() == Some(info.after_hash.as_str()))
                {
                    return Err(format!(
                        "{file} in {} matches the patch for {purl}, but the record cannot identify the registry. Save any local changes, check the source and move the matching cache copy aside before retrying.",
                        copy.location()
                    ));
                }
                continue;
            }
            match verified.status {
                VerifyRollbackStatus::Ready => patched += 1,
                // Reported before the file is compared with the patched
                // bytes: a file that holds neither side is not this
                // record's to restore, blob or no blob.
                VerifyRollbackStatus::MissingBlob => {
                    if verified.current_hash.as_deref() != Some(info.after_hash.as_str()) {
                        blocked = Some(file);
                        continue;
                    }
                    patched += 1;
                    // SECURITY: the hash is ledger text and becomes a path
                    // under the blobs directory below.
                    if is_valid_blob_hash(&info.before_hash) {
                        missing.insert(info.before_hash.clone());
                    } else {
                        unusable = Some(info.before_hash.clone());
                    }
                }
                // A file that is there and cannot be read may hold the
                // patch: fail closed, as `scan --prune` judges it.
                VerifyRollbackStatus::NotFound if !verified.is_absent() => {
                    return Err(format!(
                        "cannot check {file} in {} for {purl}: {}",
                        copy.location(),
                        verified.message.unwrap_or_default()
                    ));
                }
                VerifyRollbackStatus::NotFound | VerifyRollbackStatus::HashMismatch => {
                    blocked = Some(file);
                }
                VerifyRollbackStatus::AlreadyOriginal => {}
            }
        }
        if patched > 0 {
            // Older releases could patch the shared slot through pnpm's
            // directory source. Give the same recovery steps on previews
            // and live restores, before any blob fetch or cache writes.
            if let Some(store) = shared_store_of(common.read_scope(), &copy.path)
                .await
                .filter(|store| store.kind == SharedStoreKind::PnpmCrate)
            {
                return Err(store.refusal(ROLL_BACK_ACTION));
            }
            if let Some(file) = blocked {
                return Err(format!(
                    "the copy of {purl} in {} still carries the patch's bytes in some files but cannot be restored because {file} is missing or holds different bytes. {}",
                    copy.location(),
                    remedy(std::slice::from_ref(&copy)),
                ));
            }
            restored.files += patched;
            restored.copies.push(copy);
        } else if !dry_run
            && blocked.is_none()
            && matches!(copy.source, Source::Directory | Source::Prefix)
        {
            recheck.push(copy);
        }
    }
    // A previous restore may have put the files back but failed to
    // resync Cargo's checksums. Retry the engine's all-original path
    // before giving up the record, without claiming a file restore.
    for copy in recheck {
        let result = rollback_package_patch(
            common.read_scope(),
            purl,
            &copy.path,
            &record.files,
            &blobs,
            false,
        )
        .await;
        if !result.success {
            return Err(format!(
                "could not recheck the checksums of {purl} in {}: {}. Fix the checksum file and retry.",
                copy.location(),
                result.error.as_deref().unwrap_or("the recheck failed")
            ));
        }
    }
    if restored.copies.is_empty() {
        return Ok(None);
    }

    let advice = remedy(&restored.copies);
    let unrestored_copies = |copies: &str, why: &str| {
        format!(
            "the copy of {purl} in {copies} still carries the patch \
             and could not be restored: {why}. {advice}"
        )
    };
    let all_copies = restored.copies();
    let unrestored = |why: &str| unrestored_copies(&all_copies, why);
    if let Some(hash) = &unusable {
        return Err(unrestored(&format!(
            "the patch record names {hash:?} as an original file, which is not a blob hash"
        )));
    }
    if !missing.is_empty() && common.offline {
        return Err(unrestored(
            "its original files are not in .socket/blobs and --offline prevents downloading \
             them",
        ));
    }
    if dry_run {
        return Ok(Some(restored));
    }

    // Only a blob this call puts there is this call's to delete: one that
    // is absent now, by the entry itself (a dangling symlink is not).
    let had_blobs_dir = tokio::fs::symlink_metadata(&blobs).await.is_ok();
    let mut downloads: Vec<PathBuf> = Vec::new();
    for hash in &missing {
        let blob = blobs.join(hash);
        if matches!(
            tokio::fs::symlink_metadata(&blob).await,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            downloads.push(blob);
        }
    }
    // The copies restored so far, in order.
    let mut done = 0;
    let outcome = async {
        if !missing.is_empty() {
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
                &copy.path,
                &record.files,
                &blobs,
                false,
            )
            .await;
            if !result.success {
                let why = result.error.as_deref().unwrap_or("the restore failed");
                if done == 0 {
                    return Err(unrestored(why));
                }
                let earlier: Vec<String> = restored.copies[..done]
                    .iter()
                    .map(CargoCopy::location)
                    .collect();
                return Err(unrestored_copies(
                    &copy.location(),
                    &format!(
                        "{why}; the copies already restored to their original files: {}",
                        earlier.join(", ")
                    ),
                ));
            }
            let mut advise = |message: String| {
                restored.advisories.push(VendorWarning::new(
                    "cargo_cache_restore_advisory",
                    format!("{purl} in {}: {message}", copy.location()),
                ));
            };
            if let Some(message) = result.error {
                advise(message);
            }
            if let Some(sidecar) = result.sidecar {
                restored
                    .sidecars
                    .extend(sidecar.files.into_iter().map(|file| file.path));
                if let Some(advisory) = sidecar.advisory {
                    advise(advisory.message);
                }
            }
            done += 1;
            files += result.files_rolled_back.len();
        }
        Ok(files)
    }
    .await;
    // A copy restored before a later one failed: the retry needs the
    // remaining copies' blobs, `--offline` included, so keep them.
    let partial = outcome.is_err() && done > 0;
    if !partial {
        for blob in &downloads {
            let _ = tokio::fs::remove_file(blob).await;
        }
    }
    if !had_blobs_dir {
        // Only if the downloads were all it held.
        let _ = tokio::fs::remove_dir(&blobs).await;
    }
    // This project's compiled copies of the crate still hold the patched
    // code cargo keyed on the package id, as after a `rollback` (#387).
    // A copy already restored before a later one failed needs it as well.
    if partial {
        let _ = cargo_build_cache::invalidate_project(common.read_scope(), &common.cwd, [purl]);
    }
    restored.files = outcome?;
    restored.advisories.extend(
        cargo_build_cache::invalidate_project(common.read_scope(), &common.cwd, [purl])
            .into_iter()
            .map(|(_, detail)| VendorWarning::new(cargo_build_cache::STALE_WARNING, detail)),
    );
    Ok(Some(restored))
}
