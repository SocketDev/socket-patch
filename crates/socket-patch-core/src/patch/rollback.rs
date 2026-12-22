use std::collections::HashMap;
use std::path::Path;

use crate::manifest::schema::PatchFileInfo;
use crate::patch::apply::{
    commit_package, files_in_order, finish_package, normalize_file_path, stage_change, FileChange,
    PackageWrite, PackageWriteError,
};
use crate::patch::file_hash::compute_file_git_sha256;

/// Status of a file rollback verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyRollbackStatus {
    /// File is ready to be rolled back (current hash matches afterHash).
    Ready,
    /// File is already in the original state (current hash matches beforeHash).
    AlreadyOriginal,
    /// File hash does not match the expected afterHash.
    HashMismatch,
    /// File was not found on disk.
    NotFound,
    /// The before-hash blob needed for rollback is missing from the blobs directory.
    MissingBlob,
}

/// Result of verifying whether a single file can be rolled back.
#[derive(Debug, Clone)]
pub struct VerifyRollbackResult {
    pub file: String,
    pub status: VerifyRollbackStatus,
    pub message: Option<String>,
    pub current_hash: Option<String>,
    pub expected_hash: Option<String>,
    pub target_hash: Option<String>,
}

/// The `NotFound` message of a file that is truly absent, as opposed to
/// one that exists but could not be read or stat'd (`Failed to hash
/// file: …` / `Failed to stat file: …`) or whose key is unsafe.
pub const FILE_NOT_FOUND_MESSAGE: &str = "File not found";

impl VerifyRollbackResult {
    /// `NotFound` because the file is absent from disk — not an I/O error
    /// on a file that is there (which may still hold the patched bytes)
    /// or an unsafe key, both of which share the `NotFound` status.
    pub fn is_absent(&self) -> bool {
        self.status == VerifyRollbackStatus::NotFound
            && self.message.as_deref() == Some(FILE_NOT_FOUND_MESSAGE)
    }
}

/// The message of a file that holds neither side of its patch
/// ([`VerifyRollbackStatus::HashMismatch`]). Such a file cannot be told
/// apart: it may have been patched and then changed, or changed (or
/// built from other sources) and never patched, so the text claims
/// neither, and names no cause.
pub const NEITHER_CONTENT: &str =
    "File holds neither the patched nor the original content. Cannot safely roll back.";

/// Result of rolling back patches for a single package.
#[derive(Debug, Clone)]
pub struct RollbackResult {
    pub package_key: String,
    pub package_path: String,
    pub success: bool,
    pub files_verified: Vec<VerifyRollbackResult>,
    pub files_rolled_back: Vec<String>,
    /// Why the package failed (`success == false`). On a SUCCESSFUL result
    /// it is an advisory instead: a restored file whose ownership the
    /// caller was not privileged to put back (the bytes ARE restored — see
    /// `apply::apply_file_patch_at`).
    pub error: Option<String>,
    /// Ecosystem sidecar resync outcome — the rollback-side twin of
    /// [`ApplyResult::sidecar`](crate::patch::apply::ApplyResult::sidecar).
    /// `Some` when the ecosystem's integrity sidecar was resynced after
    /// the restore (today: cargo's `.cargo-checksum.json`) or when that
    /// resync failed (an `Error`-severity advisory; the files themselves
    /// are still rolled back). `None` when no sidecar applied or no
    /// files were rolled back (dry run, already original).
    pub sidecar: Option<crate::patch::sidecars::SidecarRecord>,
}

impl RollbackResult {
    fn new(package_key: &str, pkg_path: &Path) -> Self {
        Self {
            package_key: package_key.to_string(),
            package_path: pkg_path.display().to_string(),
            success: false,
            files_verified: Vec::new(),
            files_rolled_back: Vec::new(),
            error: None,
            sidecar: None,
        }
    }
}

/// Verify a single file can be rolled back.
///
/// A file is ready for rollback if:
/// 1. The file exists on disk.
/// 2. Its current hash matches the afterHash (patched state).
/// 3. The before-hash blob exists in the blobs directory.
///
/// A file whose current hash already matches the beforeHash is reported
/// `AlreadyOriginal` *before* the blob is checked — a finished rollback is
/// a no-op and must not be blocked by a missing (e.g. GC'd) blob it would
/// never need to read.
pub async fn verify_file_rollback(
    pkg_path: &Path,
    file_name: &str,
    file_info: &PatchFileInfo,
    blobs_path: &Path,
) -> VerifyRollbackResult {
    let normalized = normalize_file_path(file_name);
    // SECURITY: never resolve a key that escapes the package directory.
    // A poisoned `.socket/manifest.json` key like `../../home/u/.bashrc`
    // or `/etc/cron.d/x` must not be hashed, restored, or (for new files)
    // deleted. Mirror the apply path's guard — returning a blocking status
    // aborts the whole package rollback before the delete loop runs.
    if !crate::patch::apply::is_safe_relative_subpath(normalized) {
        return VerifyRollbackResult {
            file: file_name.to_string(),
            status: VerifyRollbackStatus::NotFound,
            message: Some("Unsafe patch path (escapes package directory)".to_string()),
            current_hash: None,
            expected_hash: None,
            target_hash: None,
        };
    }
    if crate::utils::containment::in_git_dir(Path::new(normalized)) {
        return VerifyRollbackResult {
            file: file_name.to_string(),
            status: VerifyRollbackStatus::NotFound,
            message: Some("Unsafe patch path (inside a .git directory)".to_string()),
            current_hash: None,
            expected_hash: None,
            target_hash: None,
        };
    }
    let filepath = pkg_path.join(normalized);

    let is_new_file = file_info.before_hash.is_empty();

    // For new files (empty beforeHash), rollback means deleting the file.
    if is_new_file {
        // Probe the directory ENTRY (`symlink_metadata`), not the symlink
        // target: a dangling symlink left where the patch-added file was
        // makes `metadata` report ENOENT, which would mis-classify the
        // entry as already rolled back. Only a true
        // NotFound means already-gone; any other stat error (ELOOP,
        // EACCES) is an unverifiable state and must fail closed.
        match tokio::fs::symlink_metadata(&filepath).await {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // File already doesn't exist — already rolled back.
                return VerifyRollbackResult {
                    file: file_name.to_string(),
                    status: VerifyRollbackStatus::AlreadyOriginal,
                    message: None,
                    current_hash: None,
                    expected_hash: None,
                    target_hash: None,
                };
            }
            Err(e) => {
                return VerifyRollbackResult {
                    file: file_name.to_string(),
                    status: VerifyRollbackStatus::NotFound,
                    message: Some(format!("Failed to stat file: {}", e)),
                    current_hash: None,
                    expected_hash: None,
                    target_hash: None,
                };
            }
            Ok(_) => {}
        }
        // A hash failure (directory/FIFO planted at the path, unreadable
        // file, dangling symlink target) is the same unverifiable state as a
        // stat failure above and must fail closed with the real error — a
        // swallowed error would misreport a content mismatch with a
        // fabricated empty hash, and would compare equal to an empty
        // `after_hash`, wrongly clearing the entry for deletion.
        let current_hash = match compute_file_git_sha256(&filepath).await {
            Ok(h) => h,
            Err(e) => {
                return VerifyRollbackResult {
                    file: file_name.to_string(),
                    status: VerifyRollbackStatus::NotFound,
                    message: Some(format!("Failed to hash file: {}", e)),
                    current_hash: None,
                    expected_hash: None,
                    target_hash: None,
                };
            }
        };
        // npm's LF-shebang form of a patch-added bin is the patched file
        // too (see `npm_bin`).
        if current_hash == file_info.after_hash
            || crate::patch::npm_bin::source_hash(&filepath)
                .await
                .as_deref()
                == Some(file_info.after_hash.as_str())
        {
            return VerifyRollbackResult {
                file: file_name.to_string(),
                status: VerifyRollbackStatus::Ready,
                message: None,
                current_hash: Some(current_hash),
                expected_hash: None,
                target_hash: None,
            };
        }
        return VerifyRollbackResult {
            file: file_name.to_string(),
            status: VerifyRollbackStatus::HashMismatch,
            message: Some(NEITHER_CONTENT.to_string()),
            current_hash: Some(current_hash),
            expected_hash: Some(file_info.after_hash.clone()),
            target_hash: None,
        };
    }

    // Hash the file straight away — the opener's own NotFound is the
    // existence probe (see `verify_file_patch`).
    let current_hash = match compute_file_git_sha256(&filepath).await {
        Ok(h) => h,
        Err(e) if crate::patch::apply::is_missing_path(&e) => {
            return VerifyRollbackResult {
                file: file_name.to_string(),
                status: VerifyRollbackStatus::NotFound,
                message: Some(FILE_NOT_FOUND_MESSAGE.to_string()),
                current_hash: None,
                expected_hash: None,
                target_hash: None,
            };
        }
        Err(e) => {
            return VerifyRollbackResult {
                file: file_name.to_string(),
                status: VerifyRollbackStatus::NotFound,
                message: Some(format!("Failed to hash file: {}", e)),
                current_hash: None,
                expected_hash: None,
                target_hash: None,
            };
        }
    };

    // Check if already in original state. This must be tested BEFORE the
    // before-blob existence check: a file that is already rolled back
    // needs no blob to restore, so a garbage-collected blob must not turn
    // a finished, no-op rollback into a spurious `MissingBlob` failure
    // (which would otherwise block the whole package's rollback).
    // npm installs a CRLF-shebang `bin` with an LF shebang (see
    // `npm_bin`): hash the content it came from too, once, when the raw
    // bytes match neither side.
    let source_hash =
        if current_hash == file_info.before_hash || current_hash == file_info.after_hash {
            None
        } else {
            crate::patch::npm_bin::source_hash(&filepath).await
        };
    if current_hash == file_info.before_hash
        || source_hash.as_deref() == Some(file_info.before_hash.as_str())
    {
        return VerifyRollbackResult {
            file: file_name.to_string(),
            status: VerifyRollbackStatus::AlreadyOriginal,
            message: None,
            current_hash: Some(current_hash),
            expected_hash: None,
            target_hash: None,
        };
    }

    // SECURITY: `beforeHash` comes from the same untrusted manifest as the
    // file keys, but is used as a path component under the blobs directory.
    // `Path::join` discards the base on an absolute "hash" and `..` walks
    // out, so an unvalidated value would turn the blob probe — and the
    // rollback loop's blob read — into an out-of-tree existence oracle, a
    // content-hash leak via the mismatch error, or an unbounded-read DoS
    // (`/dev/zero`, FIFO hang). Real blob hashes are plain hex and always
    // pass; anything path-unsafe is refused fail-closed.
    if !crate::patch::apply::is_safe_relative_subpath(&file_info.before_hash) {
        return VerifyRollbackResult {
            file: file_name.to_string(),
            status: VerifyRollbackStatus::MissingBlob,
            message: Some(format!(
                "Unsafe before-blob hash (escapes blobs directory): {}",
                file_info.before_hash
            )),
            current_hash: Some(current_hash),
            expected_hash: None,
            target_hash: None,
        };
    }
    // The one path-component invariant the apply engine enforces
    // (`read_blob`): a blob hash is 64 hex chars, so it can never carry a
    // separator. The relative-path guard above stops `..`/absolute escapes
    // but still lets `sub/x` through, where an intermediate `blobs/sub`
    // symlink would defeat the entry-type checks below (they only inspect
    // the FINAL component).
    if !crate::patch::apply::is_valid_blob_hash(&file_info.before_hash) {
        return VerifyRollbackResult {
            file: file_name.to_string(),
            status: VerifyRollbackStatus::MissingBlob,
            message: Some(format!(
                "Refusing to read blob with invalid hash {:?} (expected 64 hex chars)",
                file_info.before_hash
            )),
            current_hash: Some(current_hash),
            expected_hash: None,
            target_hash: None,
        };
    }

    // Check if before blob exists (required to actually restore the file).
    // SECURITY: probe the directory ENTRY (`symlink_metadata`), not what it
    // resolves to. The blobs directory only ever contains regular files the
    // CLI wrote, but a symlink planted at `blobs/<hash>` — committable to a
    // poisoned repo alongside the manifest, unlike the escaping hash STRING
    // the guard above blocks — would carry the restore-loop read out of the
    // blobs directory: an arbitrary out-of-tree read whose mismatch error
    // leaks the target's content hash, or an unbounded read / permanent
    // hang on a device or FIFO target. Anything that is not a regular file
    // is refused fail-closed like a missing blob; a re-download atomically
    // rename-replaces the bad entry.
    let before_blob_path = blobs_path.join(&file_info.before_hash);
    match tokio::fs::symlink_metadata(&before_blob_path).await {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return VerifyRollbackResult {
                file: file_name.to_string(),
                status: VerifyRollbackStatus::MissingBlob,
                message: Some(format!(
                    "Before blob is not a regular file: {}. Re-download the patch to enable rollback.",
                    file_info.before_hash
                )),
                current_hash: Some(current_hash),
                expected_hash: None,
                target_hash: Some(file_info.before_hash.clone()),
            };
        }
        Err(_) => {
            return VerifyRollbackResult {
                file: file_name.to_string(),
                status: VerifyRollbackStatus::MissingBlob,
                message: Some(format!(
                    "Before blob not found: {}. Re-download the patch to enable rollback.",
                    file_info.before_hash
                )),
                current_hash: Some(current_hash),
                expected_hash: None,
                target_hash: Some(file_info.before_hash.clone()),
            };
        }
    }

    // Check if matches expected patched hash (afterHash, or npm's form of
    // it).
    if current_hash != file_info.after_hash
        && source_hash.as_deref() != Some(file_info.after_hash.as_str())
    {
        return VerifyRollbackResult {
            file: file_name.to_string(),
            status: VerifyRollbackStatus::HashMismatch,
            message: Some(NEITHER_CONTENT.to_string()),
            current_hash: Some(current_hash),
            expected_hash: Some(file_info.after_hash.clone()),
            target_hash: Some(file_info.before_hash.clone()),
        };
    }

    VerifyRollbackResult {
        file: file_name.to_string(),
        status: VerifyRollbackStatus::Ready,
        message: None,
        current_hash: Some(current_hash),
        expected_hash: None,
        target_hash: Some(file_info.before_hash.clone()),
    }
}

/// The first-blocking-file error line recorded on [`RollbackResult::error`]
/// when a file cannot be rolled back. One constructor so the CLI's
/// pre-flight missing-blob abort (which synthesizes per-package results
/// before this engine runs) emits byte-identical errors — the string
/// reaches users through both stderr and the `--json` envelope.
pub fn cannot_rollback_error(file: &str, why: &str) -> String {
    format!("Cannot roll back: {file} - {why}")
}

/// Verify and rollback patches for a single package.
///
/// For each file in `files`, this function:
/// 1. Verifies the file is ready to be rolled back (or already original).
/// 2. If not dry_run, reads the before-hash blob and writes it back (or
///    deletes the file, for a patch-added one).
/// 3. Returns a summary of what happened.
///
/// pnpm peer-variant copies are handled exactly as in
/// [`apply_package_patch`](crate::patch::apply::apply_package_patch):
/// after the primary, the same verify+rollback engine runs against every
/// other physical store copy of an npm package — including when the
/// primary is already original, which is the state an earlier single-copy
/// rollback left behind (original primary, still-patched twin), and on
/// dry-run (verify only, so a preview fails closed on a copy that cannot
/// be rolled back). Apply materializes patch-ADDED files in every copy
/// too, so the deletes must reach every copy as well. A failed copy fails
/// the whole result; each copy's per-file records are merged into the
/// returned `RollbackResult` with the file qualified by the copy's path, so
/// a restore of a twin alone still counts as rolled back (see
/// [`store_copies`](crate::patch::store_copies)).
pub async fn rollback_package_patch(
    scope: crate::utils::repo_root::ReadScope,
    package_key: &str,
    pkg_path: &Path,
    files: &HashMap<String, PatchFileInfo>,
    blobs_path: &Path,
    dry_run: bool,
) -> RollbackResult {
    // One copy's engine runs behind a pointer, as apply's does (see
    // `apply::boxed`).
    crate::patch::store_copies::fan_out(scope, package_key, pkg_path, |path| async move {
        let stage = if super::pnpm_cargo::is_entry(package_key, &path) {
            match super::pnpm_cargo::Stage::for_rollback(package_key, &path).await {
                Ok(stage) => Some(stage),
                Err(e) => {
                    let mut refused = RollbackResult::new(package_key, &path);
                    refused.error = Some(format!("Cannot verify pnpm's Cargo source: {e}"));
                    return refused;
                }
            }
        } else {
            None
        };
        let target = stage.as_ref().map_or(&path, |s| &s.source);
        let mut result = crate::patch::apply::boxed(|| {
            rollback_package_patch_at(scope, package_key, target, files, blobs_path, dry_run)
        })
        .await;
        if let Some(stage) = stage {
            result.package_path = path.display().to_string();
            if result.success && !dry_run {
                if let Err(e) = stage.publish().await {
                    result.files_rolled_back.clear();
                    result.sidecar = None;
                    result.success = false;
                    result.error = Some(format!("Cannot verify pnpm's Cargo source: {e}"));
                } else {
                    super::pnpm_cargo::relink_if_pristine(package_key, &path).await;
                }
            }
        }
        result
    })
    .await
}

/// Roll back the other pnpm/vlt/Bun store copies of `pkg_path` that still
/// hold this record's patched bytes, when the primary copy was left to a
/// superseding hosted pin (#1084).
///
/// [`rollback_package_patch`] visits a package's store copies only after
/// the primary succeeds. A superseded primary fails (it holds the hosted
/// patch's bytes), so its copies are never reached. On Bun's isolated
/// linker the store entry the hosted reinstall orphaned is such a copy:
/// it still holds the agent patch, and the next `bun install` can link it
/// again. Each copy [`holds_this_patch`] is rolled back with the
/// single-copy engine and folded into the returned result, which fails if
/// any copy fails. A copy with any file at bytes the record never wrote
/// (the superseding patch's own copies, which can share a file with this
/// record) is left, as the primary is. `None` when no copy holds this
/// record's patch (or `package_key` is not npm).
pub async fn rollback_store_copies_holding_patch(
    scope: crate::utils::repo_root::ReadScope,
    package_key: &str,
    pkg_path: &Path,
    files: &HashMap<String, PatchFileInfo>,
    blobs_path: &Path,
    dry_run: bool,
) -> Option<RollbackResult> {
    if !package_key.starts_with("pkg:npm/") {
        return None;
    }
    let mut folded: Option<RollbackResult> = None;
    for copy in crate::crawlers::npm_crawler::find_store_peer_variant_copies(scope, pkg_path).await
    {
        if !holds_this_patch(&copy, files).await {
            continue;
        }
        let copy_result = crate::patch::apply::boxed(|| {
            rollback_package_patch_at(scope, package_key, &copy, files, blobs_path, dry_run)
        })
        .await;
        let result = folded.get_or_insert_with(|| RollbackResult {
            success: true,
            ..RollbackResult::new(package_key, pkg_path)
        });
        crate::patch::store_copies::fold(result, &copy, copy_result);
    }
    folded
}

/// Whether `dir` is a copy this record patched: every file is at the
/// record's patched or original bytes (a new file may be absent), and at
/// least one is at the patched bytes or cannot be checked (an unsafe key,
/// a read error other than "not found"), which may hide them. A file at
/// any other bytes, or a missing original file, marks a copy the record
/// does not own, just as it marks the primary superseded.
async fn holds_this_patch(dir: &Path, files: &HashMap<String, PatchFileInfo>) -> bool {
    let mut patched = false;
    for (file, info) in files {
        let rel = normalize_file_path(file);
        if !crate::patch::apply::is_safe_relative_subpath(rel) {
            patched = true;
            continue;
        }
        // FIFO-safe: a FIFO or device at the leaf is refused, not opened.
        match crate::utils::fs::read_regular_to_bytes(&dir.join(rel)).await {
            Ok(bytes) => {
                let hash = crate::hash::git_sha256::compute_git_sha256_from_bytes(&bytes);
                // npm's LF-shebang form of a bin counts as the content it
                // came from (see `npm_bin`); hashed once, when needed.
                let source = std::cell::OnceCell::new();
                let is = |h: &str| {
                    hash == h
                        || source
                            .get_or_init(|| crate::patch::npm_bin::source_hash_of(&bytes))
                            .as_deref()
                            == Some(h)
                };
                if is(&info.after_hash) {
                    patched = true;
                } else if !is(&info.before_hash) {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !info.before_hash.is_empty() {
                    return false;
                }
            }
            Err(_) => patched = true,
        }
    }
    patched
}

impl crate::patch::store_copies::CopyFold for RollbackResult {
    const VERB: &'static str = "roll back";

    fn success(&self) -> bool {
        self.success
    }

    fn mark_failed(&mut self, _copy: &Self) {
        self.success = false;
    }

    fn error_mut(&mut self) -> &mut Option<String> {
        &mut self.error
    }

    fn extend_files(&mut self, copy: &mut Self, qualify: &dyn Fn(&str) -> String) {
        for mut verified in copy.files_verified.drain(..) {
            verified.file = qualify(&verified.file);
            self.files_verified.push(verified);
        }
        self.files_rolled_back
            .extend(copy.files_rolled_back.drain(..).map(|file| qualify(&file)));
    }
}

/// After deleting a patch-added file, undo the directories apply created
/// for it (`create_dir_all` in `apply_file_patch_at`), so the package tree
/// is back to its pre-apply shape. In site-packages a leftover empty
/// directory still imports as a PEP 420 namespace package (#838).
///
/// The caller removes a `.py` file's now-stale bytecode first (see
/// `remove_stale_bytecode`), so an emptied `__pycache__/` is pruned here
/// like any other directory. Each parent directory is
/// removed while it is empty, deepest first, stopping at `pkg_path`
/// (never removed) or at the first directory that still holds anything.
/// Apply records no list of the directories it created, so "empty once
/// the patch's files are gone" is the test: a package directory holding
/// only patch-added files did not exist before the patch.
///
/// Only real directories are removed: each is lstat'ed first, so a
/// symlinked directory is neither removed nor walked above, and
/// `remove_dir` refuses a non-empty one atomically. Read-only parents (Go
/// module cache) are relaxed for the rmdir exactly as for the unlink.
/// Best effort: the file delete already committed the rollback, so a
/// directory that can't be removed is left in place rather than failing it.
async fn prune_emptied_parents(pkg_path: &Path, filepath: &Path) {
    if filepath.extension().is_some_and(|ext| ext == "py") {
        remove_dir_if_empty(&filepath.with_file_name("__pycache__")).await;
    }
    let Some(rel) = filepath
        .parent()
        .and_then(|parent| parent.strip_prefix(pkg_path).ok())
    else {
        return;
    };
    // Every directory between the package root and the deleted file, top
    // down. A symlink (or anything but a real directory) anywhere on the
    // chain means the deeper levels live outside this tree: prune nothing.
    let mut chain = Vec::new();
    let mut cur = pkg_path.to_path_buf();
    for component in rel.components() {
        cur.push(component);
        match tokio::fs::symlink_metadata(&cur).await {
            Ok(meta) if meta.is_dir() => chain.push(cur.clone()),
            _ => return,
        }
    }
    for dir in chain.iter().rev() {
        if !remove_dir_if_empty(dir).await {
            return;
        }
    }
}

/// Remove `dir` if it is a real (non-symlink) empty directory. Returns
/// whether it is gone.
async fn remove_dir_if_empty(dir: &Path) -> bool {
    match tokio::fs::symlink_metadata(dir).await {
        Ok(meta) if meta.is_dir() => {}
        _ => return false,
    }
    let guard = crate::patch::apply::DirWriteGuard::acquire(dir.parent()).await;
    let removed = tokio::fs::remove_dir(dir).await.is_ok();
    guard.restore().await;
    removed
}

/// The single-copy rollback engine behind [`rollback_package_patch`]:
/// verifies and rolls back the package at exactly the one `pkg_path` it is
/// given.
/// A bin of an npm package holding the raw original bytes with their CRLF
/// shebang, which a rollback before #1756 wrote over npm's form, can't be
/// run by `env`: `Ready`, so the restore writes npm's form of the
/// original (#1791). Only with the before blob at hand: a finished
/// rollback never fails for want of one.
async fn mark_crlf_bin_rewrite(
    package_key: &str,
    pkg_path: &Path,
    file_name: &str,
    file_info: &PatchFileInfo,
    blobs_path: &Path,
    verify: &mut VerifyRollbackResult,
) {
    if verify.status == VerifyRollbackStatus::AlreadyOriginal
        && !file_info.before_hash.is_empty()
        && verify.current_hash.as_deref() == Some(file_info.before_hash.as_str())
        && crate::patch::apply::is_valid_blob_hash(&file_info.before_hash)
        && tokio::fs::symlink_metadata(blobs_path.join(&file_info.before_hash))
            .await
            .is_ok_and(|m| m.is_file())
        && crate::patch::npm_bin::needs_fix(
            package_key,
            pkg_path,
            normalize_file_path(file_name),
            &file_info.before_hash,
        )
        .await
    {
        verify.status = VerifyRollbackStatus::Ready;
    }
}

async fn rollback_package_patch_at(
    scope: crate::utils::repo_root::ReadScope,
    package_key: &str,
    pkg_path: &Path,
    files: &HashMap<String, PatchFileInfo>,
    blobs_path: &Path,
    dry_run: bool,
) -> RollbackResult {
    let mut result = RollbackResult::new(package_key, pkg_path);

    // First, verify all files
    for (file_name, file_info) in files_in_order(files) {
        let mut verify_result =
            verify_file_rollback(pkg_path, file_name, file_info, blobs_path).await;
        mark_crlf_bin_rewrite(
            package_key,
            pkg_path,
            file_name,
            file_info,
            blobs_path,
            &mut verify_result,
        )
        .await;

        // If any file has issues (not ready and not already original), we can't proceed
        if verify_result.status != VerifyRollbackStatus::Ready
            && verify_result.status != VerifyRollbackStatus::AlreadyOriginal
        {
            let msg = verify_result
                .message
                .clone()
                .unwrap_or_else(|| format!("{:?}", verify_result.status));
            result.error = Some(cannot_rollback_error(&verify_result.file, &msg));
            result.files_verified.push(verify_result);
            return result;
        }

        result.files_verified.push(verify_result);
    }

    // Stop before touching disk when nothing needs restoring (all files
    // already original) or on a dry run.
    let all_original = result
        .files_verified
        .iter()
        .all(|v| v.status == VerifyRollbackStatus::AlreadyOriginal);
    // Restoring bytes into a package dir shared with other projects (PDM's
    // symlink cache, pnpm's global virtual store) would silently unpatch
    // them. Refused whenever a write would happen, dry run included; an
    // already-original shared copy needs no write and passes.
    let ecosystem = crate::crawlers::Ecosystem::from_purl(package_key);
    if !all_original || ecosystem == Some(crate::crawlers::Ecosystem::Cargo) {
        if let Some(store) = crate::patch::shared_store::shared_store_of_patch_dirs(
            scope,
            pkg_path,
            files.keys().map(String::as_str),
        )
        .await
        {
            // pnpm may already have reinstalled the pristine source.
            // Even a sidecar refresh would write into the shared slot.
            if all_original {
                result.success = true;
                return result;
            }
            result.error = Some(store.refusal(crate::patch::shared_store::ROLL_BACK_ACTION));
            return result;
        }
    }
    // An earlier run that was interrupted may have left stages behind.
    if !dry_run {
        crate::patch::apply::sweep_stale_stages(
            pkg_path,
            files,
            crate::patch::apply::STALE_STAGE_AGE,
        )
        .await;
    }
    // The files an earlier run already restored, each with the hash the
    // patch record gives the (patched) bytes it replaced: what a PyPI
    // `RECORD` row of one may still describe (see `sidecars::pypi_record`).
    let already_original: Vec<(String, String)> = result
        .files_verified
        .iter()
        .filter(|v| v.status == VerifyRollbackStatus::AlreadyOriginal)
        .filter_map(|v| Some((v.file.clone(), files.get(&v.file)?.after_hash.clone())))
        .collect();
    let pypi_pre_applies = ecosystem == Some(crate::crawlers::Ecosystem::Pypi);
    if all_original || dry_run {
        // This run restores nothing, so it never reaches the sidecar
        // resync below; an earlier rollback that died after its last
        // rename left the sidecars describing the patched bytes (apply's
        // twin, see `sidecars::recheck`). A sidecar that cannot be resynced
        // fails the package, which keeps its record for the next run.
        if !dry_run && pypi_pre_applies {
            // A `RECORD` that cannot be put back never fails the package;
            // the warning of its write rides `error` beside `success`.
            let sources = crate::patch::apply::PatchSources {
                blobs_path,
                mem_blobs: None,
            };
            let (sidecar, warning) = crate::patch::apply::boxed(|| {
                crate::patch::sidecars::pypi_record::recheck(
                    package_key,
                    pkg_path,
                    &already_original,
                    &sources,
                    true,
                )
            })
            .await;
            result.sidecar = sidecar;
            result.error = warning;
        } else if !dry_run {
            let keys: Vec<String> = result
                .files_verified
                .iter()
                .map(|v| v.file.clone())
                .collect();
            result.sidecar = crate::patch::apply::boxed(|| {
                crate::patch::sidecars::recheck(
                    package_key,
                    pkg_path,
                    &keys,
                    true,
                    "sidecar resync failed (the files are already restored)",
                )
            })
            .await;
            if let Some(why) = result.sidecar.as_ref().and_then(|s| s.fixup_failure()) {
                result.error = Some(why.to_string());
                return result;
            }
        }
        result.success = true;
        return result;
    }

    // Advisory notes from restores that committed but could not keep an
    // owner or clean up after themselves (see `apply_file_patch_at`);
    // reported on `error` alongside `success`.
    let mut warnings: Vec<String> = Vec::new();

    // A failed restore or delete fails the package with every file as it
    // was, and names the file (apply's twin, the Windows daemon advisory
    // included).
    let write_failed = |result: &mut RollbackResult, e: PackageWriteError| {
        let file = e.file.unwrap_or_default();
        let target = pkg_path.join(normalize_file_path(&file));
        if package_key.starts_with("pkg:maven/")
            && crate::patch::sidecars::maven::is_locked_by_daemon(&e.source, &target)
        {
            result.sidecar = Some(crate::patch::sidecars::SidecarRecord {
                purl: package_key.to_string(),
                ecosystem: "maven".to_string(),
                files: Vec::new(),
                advisory: Some(crate::patch::sidecars::maven::locked_by_daemon_advisory(
                    &target,
                )),
            });
        }
        let note = crate::patch::apply::not_restored_note(&e.not_restored);
        result.error = Some(if e.delete {
            format!("Failed to delete {file}: {}{note}", e.source)
        } else {
            format!(
                "{}{note}",
                cannot_rollback_error(&file, &e.source.to_string())
            )
        });
    };

    // Stage every restore, and plan every delete, before the first file is
    // changed: rolling a file back is the same operation as patching it
    // forward ("safely overwrite this file with these hash-verified
    // bytes"), so it goes through the same `PackageWrite` and gets the same
    // guarantees. A before blob that cannot be read or does not hold its
    // hash's bytes stops the package with nothing changed. pnpm store
    // copies are rolled back by the package-level wrapper, one full verify
    // each.
    let pending: std::collections::HashSet<&str> = result
        .files_verified
        .iter()
        .filter(|v| v.status != VerifyRollbackStatus::AlreadyOriginal)
        .map(|v| v.file.as_str())
        .collect();
    // A PyPI `RECORD` row is put back only when it describes the (patched)
    // bytes the restore replaces, so they are read before anything is
    // changed (see `sidecars::pypi_record`).
    let mut pypi_pre = {
        let to_restore: Vec<String> = result
            .files_verified
            .iter()
            .filter(|v| v.status != VerifyRollbackStatus::AlreadyOriginal)
            .map(|v| v.file.clone())
            .collect();
        crate::patch::apply::boxed(|| {
            crate::patch::sidecars::pypi_record::snapshot(
                package_key,
                pkg_path,
                &to_restore,
                &already_original,
            )
        })
        .await
    };
    let mut write = PackageWrite::new();
    // Each changed file, and whether it was deleted.
    let mut changed: Vec<(&String, bool)> = Vec::new();
    for (file_name, file_info) in files_in_order(files) {
        if !pending.contains(file_name.as_str()) {
            continue;
        }

        // New files (empty beforeHash): delete instead of restoring.
        let change = if file_info.before_hash.is_empty() {
            FileChange::Delete
        } else {
            // SECURITY: defense-in-depth twin of the verify-time guards —
            // never join an unvalidated manifest hash onto the blobs
            // directory at the read syscall either. Verify already blocks
            // unsafe hashes, but this read must not depend on it.
            let blob = if !crate::patch::apply::is_safe_relative_subpath(&file_info.before_hash) {
                Err(format!(
                    "Unsafe before-blob hash (escapes blobs directory): {}",
                    file_info.before_hash
                ))
            } else if !crate::patch::apply::is_valid_blob_hash(&file_info.before_hash) {
                Err(format!(
                    "Refusing to read blob with invalid hash {:?} (expected 64 hex chars)",
                    file_info.before_hash
                ))
            } else {
                // `read_blob_entry` lstat's the ENTRY (a planted symlink is
                // refused, never followed) and opens FIFO-safe.
                let blob_path = blobs_path.join(&file_info.before_hash);
                match crate::patch::apply::read_blob_entry(&blob_path).await {
                    Ok(content) => {
                        let hash = crate::hash::git_sha256::compute_git_sha256_from_bytes(&content);
                        if hash == file_info.before_hash {
                            Ok(content)
                        } else {
                            Err(crate::patch::apply::corrupt_blob_error(&blob_path, &hash))
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Err(format!(
                        "Before blob is not a regular file: {}",
                        file_info.before_hash
                    )),
                    Err(e) => Err(format!(
                        "Failed to read blob {}: {}",
                        file_info.before_hash, e
                    )),
                }
            };
            // A bin npm installed with an LF shebang gets the original in
            // that form, the bytes `npm install` leaves (see `npm_bin`).
            let formed = match blob {
                Ok(content) => crate::patch::npm_bin::form_for_write(
                    package_key,
                    pkg_path,
                    normalize_file_path(file_name),
                    &file_info.after_hash,
                    std::borrow::Cow::Owned(content),
                    &file_info.before_hash,
                )
                .await
                .map_err(|e| e.to_string()),
                Err(msg) => Err(msg),
            };
            match formed {
                // The file keeps the mode it has: a rollback restores
                // content, and never gives back a write bit a patch cleared.
                Ok((content, hash)) => FileChange::Write {
                    content: content.into_owned(),
                    hash,
                    mode: None,
                },
                Err(msg) => {
                    crate::patch::apply::abort_package(write).await;
                    result.error = Some(cannot_rollback_error(file_name, &msg));
                    return result;
                }
            }
        };

        if let Some(pre) = &mut pypi_pre {
            match &change {
                FileChange::Write { content, .. } => pre.will_hold(file_name, content),
                FileChange::Delete => pre.will_be_gone(file_name),
            }
        }
        let deleted = matches!(change, FileChange::Delete);
        write = match stage_change(write, pkg_path, file_name, change).await {
            Ok((write, warning)) => {
                warnings.extend(warning);
                write
            }
            Err(e) => {
                write_failed(&mut result, e);
                return result;
            }
        };
        changed.push((file_name, deleted));
    }

    // The files whose sidecar entries are resynced: the ones this run
    // restores, and the ones verified `AlreadyOriginal`. A previous
    // rollback that stopped partway restored those but never reached its
    // sidecars, so their entries still carry the PATCHED hashes apply's
    // fixup wrote. They exist at their before-hash (or, for patch-added
    // files, are already deleted, which the resync handles by dropping the
    // entry), so the rehash changes nothing in the common already-synced
    // case.
    let resync_files: Vec<String> = changed
        .iter()
        .map(|(file, _)| (*file).clone())
        .chain(already_original.iter().map(|(file, _)| file.clone()))
        .collect();
    // A PyPI `RECORD` goes into this same write, behind the files: one
    // device flush covers them all, and a `RECORD` that cannot be renamed
    // fails nothing (see `sidecars::pypi_record`).
    let mut record_plan = None;
    if let Some(pre) = &pypi_pre {
        let sources = crate::patch::apply::PatchSources {
            blobs_path,
            mem_blobs: None,
        };
        let mut plan = crate::patch::apply::boxed(|| {
            crate::patch::sidecars::pypi_record::plan(
                package_key,
                pkg_path,
                &resync_files,
                pre,
                Some(&sources),
            )
        })
        .await;
        write = crate::patch::apply::boxed(|| plan.stage(write, &mut warnings)).await;
        record_plan = Some(plan);
    }

    let write = match commit_package(write).await {
        Ok(write) => write,
        Err(e) => {
            write_failed(&mut result, e);
            return result;
        }
    };
    // Ecosystem sidecar resync — the rollback-side twin of apply's
    // `dispatch_fixup` boundary, and like it made before the write is
    // closed. Apply rewrote integrity sidecars to the patched hashes; with
    // the original bytes now restored those hashes are stale in the other
    // direction (cargo refuses to build a vendored crate whose
    // `.cargo-checksum.json` disagrees with its sources). A resync that
    // fails fails the package and the restored files are put back, so the
    // package stays what its record says: patched. It also rides an
    // `Error`-severity `sidecar_fixup_failed` record. (A PyPI `RECORD` is
    // not such a sidecar: it was renamed with the files, or was not, and
    // neither fails the rollback. See `sidecars::pypi_record`.)
    if let Some(plan) = record_plan {
        result.sidecar = plan.rolled_back(package_key, pkg_path, write.optional_failure());
    } else {
        use crate::patch::sidecars::{
            dispatch_fixup_with, dispatch_rollback_fixup, fixup_failed_record,
        };
        let resynced = crate::patch::apply::boxed(|| {
            dispatch_rollback_fixup(package_key, pkg_path, &resync_files)
        })
        .await;
        match resynced {
            Ok(record) => result.sidecar = record,
            Err(e) => {
                let not_restored = crate::patch::apply::undo_package(write).await;
                // Whatever the failed resync had already rewritten is put
                // back in line with the patched files. Best-effort.
                let _ = dispatch_fixup_with(package_key, pkg_path, &resync_files, None).await;
                let message = if not_restored.is_empty() {
                    format!("sidecar resync failed (the restored files were put back): {e}")
                } else {
                    format!(
                        "sidecar resync failed: {e}{}",
                        crate::patch::apply::not_restored_note(&not_restored)
                    )
                };
                result.error = Some(message.clone());
                result.sidecar = Some(fixup_failed_record(package_key, message));
                return result;
            }
        }
    }

    warnings.extend(finish_package(write).await);
    for (file_name, deleted) in changed {
        let filepath = pkg_path.join(normalize_file_path(file_name));
        // The bytecode goes whatever the pruning decides: a stale `.pyc` of
        // a rewritten or deleted module must not outlive it, and a failed
        // delete is reported (`stale_bytecode_not_removed`).
        warnings.extend(
            crate::patch::apply::remove_stale_bytecode(
                &filepath,
                crate::patch::apply::StaleBytecode::All,
            )
            .await,
        );
        if deleted {
            prune_emptied_parents(pkg_path, &filepath).await;
        }
        result.files_rolled_back.push(file_name.clone());
    }

    if !warnings.is_empty() {
        result.error = Some(warnings.join("; "));
    }
    result.success = true;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    // The rollback write path IS `apply_file_patch_at` (see the restore loop
    // in `rollback_package_patch_at`); these tests pin the guarantees
    // rollback relies on from it.
    use crate::patch::apply::apply_file_patch_at;

    /// With several missing files the error always names the first one
    /// in file-name order, not whichever the `HashMap` yields first.
    #[tokio::test]
    async fn test_rollback_missing_files_error_names_the_first_in_order() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let mut files = HashMap::new();
        for name in ["lodash.min.js", "lodash.js", "package/z.js", "fp.js"] {
            files.insert(
                name.to_string(),
                PatchFileInfo {
                    before_hash: "a".repeat(64),
                    after_hash: "b".repeat(64),
                    mode: None,
                },
            );
        }
        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/lodash@4.17.20",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            true,
        )
        .await;
        assert_eq!(
            result.error.as_deref(),
            Some("Cannot roll back: fp.js - File not found")
        );
    }

    #[tokio::test]
    async fn test_verify_file_rollback_not_found() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let file_info = PatchFileInfo {
            before_hash: "aaa".to_string(),
            after_hash: "bbb".to_string(),
            mode: None,
        };

        let result = verify_file_rollback(
            pkg_dir.path(),
            "nonexistent.js",
            &file_info,
            blobs_dir.path(),
        )
        .await;
        assert_eq!(result.status, VerifyRollbackStatus::NotFound);
    }

    #[tokio::test]
    async fn test_verify_file_rollback_missing_blob() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let content = b"patched content";
        tokio::fs::write(pkg_dir.path().join("index.js"), content)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            // A well-formed (64-hex) hash that no blob carries.
            before_hash: "0".repeat(64),
            after_hash: compute_git_sha256_from_bytes(content),
            mode: None,
        };

        let result =
            verify_file_rollback(pkg_dir.path(), "index.js", &file_info, blobs_dir.path()).await;
        assert_eq!(result.status, VerifyRollbackStatus::MissingBlob);
        assert!(result.message.unwrap().contains("Before blob not found"));
    }

    #[tokio::test]
    async fn test_verify_file_rollback_ready() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        // File is in patched state
        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();

        // Before blob exists
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash: before_hash.clone(),
            after_hash: after_hash.clone(),
            mode: None,
        };

        let result =
            verify_file_rollback(pkg_dir.path(), "index.js", &file_info, blobs_dir.path()).await;
        assert_eq!(result.status, VerifyRollbackStatus::Ready);
        assert_eq!(result.current_hash.unwrap(), after_hash);
    }

    #[tokio::test]
    async fn test_verify_file_rollback_already_original() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let before_hash = compute_git_sha256_from_bytes(original);

        // File is already in original state
        tokio::fs::write(pkg_dir.path().join("index.js"), original)
            .await
            .unwrap();

        // Before blob exists
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash: before_hash.clone(),
            after_hash: "bbbb".to_string(),
            mode: None,
        };

        let result =
            verify_file_rollback(pkg_dir.path(), "index.js", &file_info, blobs_dir.path()).await;
        assert_eq!(result.status, VerifyRollbackStatus::AlreadyOriginal);
    }

    #[tokio::test]
    async fn test_verify_file_rollback_hash_mismatch() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let before_hash = compute_git_sha256_from_bytes(original);

        // File has been modified to something unexpected
        tokio::fs::write(pkg_dir.path().join("index.js"), b"something unexpected")
            .await
            .unwrap();

        // Before blob exists
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash,
            after_hash: "expected_after_hash".to_string(),
            mode: None,
        };

        let result =
            verify_file_rollback(pkg_dir.path(), "index.js", &file_info, blobs_dir.path()).await;
        assert_eq!(result.status, VerifyRollbackStatus::HashMismatch);
        assert_eq!(result.message.as_deref(), Some(NEITHER_CONTENT));
    }

    #[tokio::test]
    async fn test_rollback_file_patch_success() {
        let dir = tempfile::tempdir().unwrap();
        let original = b"original content";
        let original_hash = compute_git_sha256_from_bytes(original);

        // File currently has patched content
        tokio::fs::write(dir.path().join("index.js"), b"patched")
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "index.js", original, &original_hash)
            .await
            .unwrap();

        let written = tokio::fs::read(dir.path().join("index.js")).await.unwrap();
        assert_eq!(written, original);
    }

    #[tokio::test]
    async fn test_rollback_file_patch_hash_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("index.js"), b"patched")
            .await
            .unwrap();

        let result =
            apply_file_patch_at(dir.path(), "index.js", b"original content", "wrong_hash").await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Hash verification failed"));
    }

    /// Validate-before-write: a corrupt/mismatched rollback blob must be
    /// refused *before* any disk write, leaving the on-disk file
    /// byte-identical to its pre-call (patched) state and dropping no
    /// `.socket-stage-*` litter.
    #[tokio::test]
    async fn test_rollback_file_patch_hash_mismatch_leaves_file_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        tokio::fs::write(&path, b"patched bytes on disk")
            .await
            .unwrap();

        let result =
            apply_file_patch_at(dir.path(), "index.js", b"original content", "wrong_hash").await;
        assert!(result.is_err());

        // The file must NOT have been overwritten with the bad blob.
        assert_eq!(
            tokio::fs::read(&path).await.unwrap(),
            b"patched bytes on disk"
        );

        // No staged temp file leaked into the directory.
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.starts_with(".socket-stage-") && !name.starts_with(".socket-cow-"),
                "stage/cow litter leaked: {name}"
            );
        }
    }

    /// Copy-on-write safety: rolling back a file that shares an inode
    /// with a sibling (the pnpm / Go-cache hardlink case) must only
    /// restore *our* copy. The sibling — another project's view or the
    /// shared store entry — must keep its bytes.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_file_patch_does_not_propagate_to_hardlinked_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project").join("foo.js");
        let sibling = dir.path().join("sibling.js");
        tokio::fs::create_dir_all(project.parent().unwrap())
            .await
            .unwrap();

        // Both paths point at the same inode, both currently "patched".
        tokio::fs::write(&sibling, b"patched bytes").await.unwrap();
        tokio::fs::hard_link(&sibling, &project).await.unwrap();

        let original = b"original bytes";
        let original_hash = compute_git_sha256_from_bytes(original);
        apply_file_patch_at(
            project.parent().unwrap(),
            "foo.js",
            original,
            &original_hash,
        )
        .await
        .unwrap();

        // Our project view is rolled back...
        assert_eq!(tokio::fs::read(&project).await.unwrap(), original);
        // ...but the sibling inode is untouched.
        assert_eq!(tokio::fs::read(&sibling).await.unwrap(), b"patched bytes");
    }

    /// Permission fidelity: rolling back a read-only file (Go module
    /// cache marks sources `0o444`) must restore the original content
    /// AND leave the file read-only afterward.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_file_patch_preserves_readonly_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        let original = b"original content";
        let original_hash = compute_git_sha256_from_bytes(original);

        tokio::fs::write(&path, b"patched content").await.unwrap();
        // Read-only patched file, as apply would have left a Go-cache source.
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "index.js", original, &original_hash)
            .await
            .unwrap();

        assert_eq!(tokio::fs::read(&path).await.unwrap(), original);
        let mode = tokio::fs::metadata(&path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            mode, 0o444,
            "rollback must restore the read-only mode, not leave the file writable"
        );
    }

    /// End-to-end rollback against a fully read-only package directory
    /// (Go cache: `0o444` files inside a `0o555` directory). The atomic
    /// stage+rename path must temporarily grant directory write, restore
    /// content, and put the directory mode back.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_package_patch_in_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;

        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();
        // Lock the file and directory down, Go-cache style.
        tokio::fs::set_permissions(
            pkg_dir.path().join("index.js"),
            std::fs::Permissions::from_mode(0o444),
        )
        .await
        .unwrap();
        tokio::fs::set_permissions(pkg_dir.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:golang/example.com/x@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success, "expected success: {:?}", result.error);
        assert_eq!(result.files_rolled_back.len(), 1);
        assert_eq!(
            tokio::fs::read(pkg_dir.path().join("index.js"))
                .await
                .unwrap(),
            original
        );
        // Directory mode restored to exactly 0o555.
        assert_eq!(
            tokio::fs::metadata(pkg_dir.path())
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o555,
        );

        // Re-grant write so the TempDir can clean itself up.
        tokio::fs::set_permissions(pkg_dir.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_rollback_package_patch_success() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        // File is in patched state
        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();

        // Before blob exists
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: before_hash.clone(),
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success);
        assert_eq!(result.files_rolled_back.len(), 1);
        assert!(result.error.is_none());

        // Verify file was restored
        let content = tokio::fs::read(pkg_dir.path().join("index.js"))
            .await
            .unwrap();
        assert_eq!(content, original);
    }

    #[tokio::test]
    async fn test_rollback_package_patch_dry_run() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            true, // dry run
        )
        .await;

        assert!(result.success);
        assert_eq!(result.files_rolled_back.len(), 0); // dry run

        // File should still be patched
        let content = tokio::fs::read(pkg_dir.path().join("index.js"))
            .await
            .unwrap();
        assert_eq!(content, patched);
    }

    #[tokio::test]
    async fn test_rollback_package_patch_all_original() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let before_hash = compute_git_sha256_from_bytes(original);

        // File is already original
        tokio::fs::write(pkg_dir.path().join("index.js"), original)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: "bbbb".to_string(),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success);
        assert_eq!(result.files_rolled_back.len(), 0);
    }

    #[tokio::test]
    async fn test_rollback_package_patch_missing_blob_blocks() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        tokio::fs::write(pkg_dir.path().join("index.js"), b"patched content")
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                // A well-formed (64-hex) hash that no blob carries.
                before_hash: "0".repeat(64),
                after_hash: "bbbb".to_string(),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(!result.success);
        assert!(result.error.is_some());
    }

    /// Blob-vs-already-original ordering: a file already at
    /// its original (`beforeHash`) state must verify as `AlreadyOriginal`
    /// even when the before-blob is gone. A finished rollback needs no
    /// blob to restore, so a GC'd blob must NOT downgrade it to
    /// `MissingBlob`.
    #[tokio::test]
    async fn test_verify_file_rollback_already_original_without_blob() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let before_hash = compute_git_sha256_from_bytes(original);

        // File is already at its original state, but NO before-blob exists.
        tokio::fs::write(pkg_dir.path().join("index.js"), original)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash,
            after_hash: "some_after_hash".to_string(),
            mode: None,
        };

        let result =
            verify_file_rollback(pkg_dir.path(), "index.js", &file_info, blobs_dir.path()).await;
        assert_eq!(result.status, VerifyRollbackStatus::AlreadyOriginal);
    }

    /// Package-level consequence of that ordering: an already-original
    /// file whose blob was GC'd must not block its sibling's real
    /// rollback. The whole package should succeed and the ready file
    /// should be restored.
    #[tokio::test]
    async fn test_rollback_package_patch_already_original_missing_blob_does_not_block() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        // File A: already at original state; its before-blob is absent.
        let a_original = b"a original";
        let a_before = compute_git_sha256_from_bytes(a_original);
        tokio::fs::write(pkg_dir.path().join("a.js"), a_original)
            .await
            .unwrap();

        // File B: still patched; before-blob present, ready to roll back.
        let b_original = b"b original";
        let b_patched = b"b patched";
        let b_before = compute_git_sha256_from_bytes(b_original);
        let b_after = compute_git_sha256_from_bytes(b_patched);
        tokio::fs::write(pkg_dir.path().join("b.js"), b_patched)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&b_before), b_original)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "a.js".to_string(),
            PatchFileInfo {
                before_hash: a_before,
                after_hash: "a_after".to_string(),
                mode: None,
            },
        );
        files.insert(
            "b.js".to_string(),
            PatchFileInfo {
                before_hash: b_before,
                after_hash: b_after,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success, "expected success: {:?}", result.error);
        assert_eq!(result.files_rolled_back, vec!["b.js".to_string()]);
        assert_eq!(
            tokio::fs::read(pkg_dir.path().join("b.js")).await.unwrap(),
            b_original
        );
        // A was already original and untouched.
        assert_eq!(
            tokio::fs::read(pkg_dir.path().join("a.js")).await.unwrap(),
            a_original
        );
    }

    /// SECURITY (verify path-escape guard): a manifest key that escapes
    /// the package directory must be refused at verification — never
    /// hashed or stat'd through `pkg_path.join`. Returns a blocking
    /// status (not Ready/AlreadyOriginal) so the package rollback aborts.
    #[tokio::test]
    async fn test_verify_file_rollback_rejects_path_escape() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let file_info = PatchFileInfo {
            before_hash: "aaa".to_string(),
            after_hash: "bbb".to_string(),
            mode: None,
        };

        for escape in ["package/../../escape.js", "../escape.js", "/etc/passwd"] {
            let result =
                verify_file_rollback(pkg_dir.path(), escape, &file_info, blobs_dir.path()).await;
            assert_ne!(result.status, VerifyRollbackStatus::Ready, "key: {escape}");
            assert_ne!(
                result.status,
                VerifyRollbackStatus::AlreadyOriginal,
                "key: {escape}"
            );
            assert!(result.message.unwrap().contains("Unsafe patch path"));
        }
    }

    /// SECURITY (new-file delete path-escape): the new-file deletion
    /// branch builds the path itself and calls `remove_file` directly,
    /// bypassing `apply_file_patch_at`'s guard. A poisoned manifest with an
    /// empty `beforeHash` and an escaping key must NOT unlink a file
    /// outside the package dir.
    #[tokio::test]
    async fn test_rollback_package_patch_new_file_path_escape_blocked() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();

        // A sentinel file OUTSIDE the package directory that must survive.
        let sentinel_content = b"do not delete me\n";
        let sentinel = root.path().join("sentinel.txt");
        tokio::fs::write(&sentinel, sentinel_content).await.unwrap();

        let mut files = HashMap::new();
        files.insert(
            // Empty beforeHash => "new file", delete branch. afterHash matches
            // the sentinel so a missing guard would let the delete through.
            "package/../sentinel.txt".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: compute_git_sha256_from_bytes(sentinel_content),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            &pkg_dir,
            &files,
            &blobs_dir,
            false,
        )
        .await;

        assert!(!result.success, "escaping delete must be refused");
        assert!(result.files_rolled_back.is_empty());
        // The out-of-tree sentinel must be untouched.
        assert_eq!(
            tokio::fs::read(&sentinel).await.unwrap(),
            sentinel_content,
            "rollback must not delete a file outside the package directory"
        );
    }

    /// New-file rollback (empty `beforeHash`): the file the patch added
    /// is deleted when its content still matches `afterHash`.
    #[tokio::test]
    async fn test_rollback_package_patch_new_file_deleted() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let added = b"file added by the patch\n";
        let after_hash = compute_git_sha256_from_bytes(added);
        let path = pkg_dir.path().join("added.js");
        tokio::fs::write(&path, added).await.unwrap();

        let mut files = HashMap::new();
        files.insert(
            "added.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success, "expected success: {:?}", result.error);
        assert_eq!(result.files_rolled_back, vec!["added.js".to_string()]);
        assert!(
            tokio::fs::metadata(&path).await.is_err(),
            "the patch-added file must be deleted on rollback"
        );
    }

    /// New-file rollback is a no-op (success, nothing deleted) when the
    /// added file is already gone — e.g. the operator removed it by hand.
    #[tokio::test]
    async fn test_rollback_package_patch_new_file_already_gone() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let mut files = HashMap::new();
        files.insert(
            "added.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: compute_git_sha256_from_bytes(b"whatever"),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success, "expected success: {:?}", result.error);
        assert_eq!(result.files_rolled_back.len(), 0);
    }

    /// Read-only-dir delete: deleting a patch-added file
    /// requires write permission on the *parent directory*. A Go-cache
    /// style read-only directory (0o555) must be temporarily relaxed for
    /// the unlink and restored to its exact prior mode afterward.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_package_patch_new_file_delete_in_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;

        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let added = b"added by patch\n";
        let after_hash = compute_git_sha256_from_bytes(added);
        let path = pkg_dir.path().join("added.js");
        tokio::fs::write(&path, added).await.unwrap();
        // Read-only file inside a read-only directory (Go cache layout).
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
            .await
            .unwrap();
        tokio::fs::set_permissions(pkg_dir.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "added.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:golang/example.com/x@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success, "expected success: {:?}", result.error);
        assert_eq!(result.files_rolled_back, vec!["added.js".to_string()]);
        assert!(tokio::fs::metadata(&path).await.is_err());
        // Directory mode restored to exactly 0o555.
        assert_eq!(
            tokio::fs::metadata(pkg_dir.path())
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o555,
        );

        // Re-grant write so the TempDir can clean itself up.
        tokio::fs::set_permissions(pkg_dir.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
    }

    /// Build a new-file manifest (empty `beforeHash`) for `names`, writing
    /// each file under `pkg` with its content so it verifies as patched.
    async fn write_added_files(pkg: &Path, names: &[&str]) -> HashMap<String, PatchFileInfo> {
        let mut files = HashMap::new();
        for name in names {
            let body = format!("added {name}\n");
            let path = pkg.join(name);
            tokio::fs::create_dir_all(path.parent().unwrap())
                .await
                .unwrap();
            tokio::fs::write(&path, body.as_bytes()).await.unwrap();
            files.insert(
                name.to_string(),
                PatchFileInfo {
                    before_hash: String::new(),
                    after_hash: compute_git_sha256_from_bytes(body.as_bytes()),
                    mode: None,
                },
            );
        }
        files
    }

    /// #838: a patch that added `six_safe/__init__.py` (a new top-level
    /// directory in site-packages) must leave no `six_safe/` behind after
    /// rollback, or Python keeps importing it as a namespace package.
    #[tokio::test]
    async fn test_rollback_new_file_prunes_created_top_level_dir() {
        let site = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let files = write_added_files(site.path(), &["six_safe/__init__.py"]).await;

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:pypi/six@1.16.0",
            site.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;

        assert!(result.success, "{:?}", result.error);
        assert!(
            tokio::fs::symlink_metadata(site.path().join("six_safe"))
                .await
                .is_err(),
            "the directory apply created must be removed"
        );
        assert!(site.path().exists(), "the package root is never removed");
    }

    /// #838 nested variant: `six_safe/sub/__init__.py` leaves neither
    /// `six_safe/sub/` nor `six_safe/`, including a `__pycache__/` that
    /// only holds bytecode for the deleted module.
    #[tokio::test]
    async fn test_rollback_new_file_prunes_nested_dirs_and_stale_pycache() {
        let site = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let files = write_added_files(site.path(), &["six_safe/sub/__init__.py"]).await;
        let cache = site.path().join("six_safe/sub/__pycache__");
        tokio::fs::create_dir_all(&cache).await.unwrap();
        tokio::fs::write(cache.join("__init__.cpython-313.pyc"), b"pyc")
            .await
            .unwrap();
        tokio::fs::write(cache.join("__init__.cpython-313.opt-1.pyc"), b"pyc")
            .await
            .unwrap();

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:pypi/six@1.16.0",
            site.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;

        assert!(result.success, "{:?}", result.error);
        assert!(
            tokio::fs::symlink_metadata(site.path().join("six_safe"))
                .await
                .is_err(),
            "every directory apply created must be removed, deepest first"
        );
    }

    /// Pruning stops at the first directory that still holds something
    /// the patch did not add: an unrelated file, or bytecode for a module
    /// that still exists.
    #[tokio::test]
    async fn test_rollback_new_file_keeps_dirs_that_are_not_empty() {
        let site = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let files = write_added_files(site.path(), &["pkg/sub/added.py"]).await;
        tokio::fs::write(site.path().join("pkg/keep.py"), b"x")
            .await
            .unwrap();
        let cache = site.path().join("pkg/sub/__pycache__");
        tokio::fs::create_dir_all(&cache).await.unwrap();
        tokio::fs::write(cache.join("added.cpython-313.pyc"), b"pyc")
            .await
            .unwrap();
        tokio::fs::write(cache.join("other.cpython-313.pyc"), b"pyc")
            .await
            .unwrap();

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:pypi/pkg@1.0.0",
            site.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;

        assert!(result.success, "{:?}", result.error);
        assert!(!cache.join("added.cpython-313.pyc").exists());
        assert!(cache.join("other.cpython-313.pyc").exists());
        assert!(site.path().join("pkg/keep.py").exists());
    }

    /// Several added files in one new directory: the directory goes once
    /// the last of them is deleted, whatever order they are processed in.
    #[tokio::test]
    async fn test_rollback_new_files_sharing_a_created_dir_prune_it() {
        let pkg = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let files = write_added_files(pkg.path(), &["lib/new/a.js", "lib/new/b.js"]).await;
        tokio::fs::write(pkg.path().join("index.js"), b"x")
            .await
            .unwrap();
        tokio::fs::create_dir_all(pkg.path().join("lib/old"))
            .await
            .unwrap();
        tokio::fs::write(pkg.path().join("lib/old/c.js"), b"x")
            .await
            .unwrap();

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/x@1.0.0",
            pkg.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;

        assert!(result.success, "{:?}", result.error);
        assert!(!pkg.path().join("lib/new").exists());
        assert!(pkg.path().join("lib/old/c.js").exists());
    }

    /// A symlinked parent directory that leads out of the package is never
    /// deleted through or pruned: the rollback refuses before touching
    /// anything (B25 containment), so the file, `inner` and the link all
    /// stay.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_new_file_prune_never_follows_a_symlinked_dir() {
        let pkg = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let target = outside.path().join("real");
        tokio::fs::create_dir_all(target.join("inner"))
            .await
            .unwrap();
        std::os::unix::fs::symlink(&target, pkg.path().join("link")).unwrap();
        let files = write_added_files(pkg.path(), &["link/inner/added.js"]).await;

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/x@1.0.0",
            pkg.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;

        assert!(!result.success);
        let err = result.error.as_deref().unwrap_or_default();
        assert!(
            err.contains(crate::patch::shared_store::OUTSIDE_INSTALL_TREE_REFUSAL_MARKER),
            "{err}"
        );
        assert!(target.join("inner/added.js").exists(), "nothing deleted");
        assert!(target.join("inner").is_dir());
        assert!(tokio::fs::symlink_metadata(pkg.path().join("link"))
            .await
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(target.exists());
    }

    /// The prune also works under a read-only (Go cache style) package
    /// root: the parent is relaxed for the rmdir and its mode restored.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_new_file_prunes_created_dir_under_readonly_root() {
        use std::os::unix::fs::PermissionsExt;

        let pkg = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let files = write_added_files(pkg.path(), &["newdir/added.go"]).await;
        tokio::fs::set_permissions(pkg.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:golang/example.com/x@1.0.0",
            pkg.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;

        let mode = tokio::fs::metadata(pkg.path())
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        tokio::fs::set_permissions(pkg.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
        assert!(result.success, "{:?}", result.error);
        assert!(!pkg.path().join("newdir").exists());
        assert_eq!(mode, 0o555);
    }

    /// SECURITY (before-blob hash path-escape at verify): `beforeHash`
    /// comes from the same untrusted manifest as the file keys, but is
    /// joined onto the blobs directory as a path component. A traversal
    /// (`../x`) or absolute "hash" must be refused at verification —
    /// `Path::join` discards the base on an absolute string and `..`
    /// walks out, so an escaping hash must never verify `Ready` and let the
    /// rollback loop read an arbitrary out-of-tree path (existence oracle,
    /// unbounded read of `/dev/zero`, FIFO hang).
    #[tokio::test]
    async fn test_verify_file_rollback_rejects_blob_hash_escape() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();

        // An out-of-tree file the escaping "hash" resolves to.
        let secret = root.path().join("secret.txt");
        tokio::fs::write(&secret, b"out of tree").await.unwrap();

        let patched = b"patched content";
        tokio::fs::write(pkg_dir.join("index.js"), patched)
            .await
            .unwrap();

        let escapes = [
            "../secret.txt".to_string(),
            // Absolute path: Path::join discards the blobs-dir base entirely.
            secret.to_string_lossy().into_owned(),
        ];
        for before_hash in escapes {
            let file_info = PatchFileInfo {
                before_hash: before_hash.clone(),
                after_hash: compute_git_sha256_from_bytes(patched),
                mode: None,
            };
            let result = verify_file_rollback(&pkg_dir, "index.js", &file_info, &blobs_dir).await;
            assert_ne!(
                result.status,
                VerifyRollbackStatus::Ready,
                "hash: {before_hash}"
            );
            assert_ne!(
                result.status,
                VerifyRollbackStatus::AlreadyOriginal,
                "hash: {before_hash}"
            );
        }
    }

    /// SECURITY (before-blob escape at the read site): a poisoned manifest
    /// whose `beforeHash` escapes the blobs directory must fail the
    /// package rollback with the path-safety error, never leaking the
    /// out-of-tree file's git-sha256 into the error message ("Got: <hash>")
    /// — an existence + content-hash oracle over any host file.
    #[tokio::test]
    async fn test_rollback_package_patch_blob_hash_escape_blocked() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();

        let secret_content = b"top secret contents\n";
        tokio::fs::write(root.path().join("secret.txt"), secret_content)
            .await
            .unwrap();

        let patched = b"patched content";
        tokio::fs::write(pkg_dir.join("index.js"), patched)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: "../secret.txt".to_string(),
                after_hash: compute_git_sha256_from_bytes(patched),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            &pkg_dir,
            &files,
            &blobs_dir,
            false,
        )
        .await;

        assert!(!result.success, "escaping blob hash must be refused");
        assert!(result.files_rolled_back.is_empty());
        let err = result.error.unwrap();
        let secret_hash = compute_git_sha256_from_bytes(secret_content);
        assert!(
            !err.contains(&secret_hash),
            "error must not leak the out-of-tree file's content hash: {err}"
        );
        assert!(
            err.contains("Unsafe before-blob hash"),
            "unexpected error: {err}"
        );
        // The patched file must be untouched.
        assert_eq!(
            tokio::fs::read(pkg_dir.join("index.js")).await.unwrap(),
            patched
        );
    }

    /// New-file dangling symlink: `metadata()` follows symlinks, so a
    /// dangling symlink left where the patch-added file was would read
    /// ENOENT → `AlreadyOriginal`. The entry probe must be
    /// `symlink_metadata`: a path occupied by
    /// something that is neither the added file nor absent is a modified
    /// state and must fail closed, like every other modified state.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_package_patch_new_file_dangling_symlink_blocks() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let path = pkg_dir.path().join("added.js");
        std::os::unix::fs::symlink("does-not-exist", &path).unwrap();

        let mut files = HashMap::new();
        files.insert(
            "added.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: compute_git_sha256_from_bytes(b"added by patch\n"),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(
            !result.success,
            "a dangling symlink at the added path is a modified state and must block"
        );
        assert!(result.files_rolled_back.is_empty());
        // The stray entry is still there — it must not be silently ignored.
        assert!(tokio::fs::symlink_metadata(&path).await.is_ok());
    }

    /// Cargo sidecar resync: apply rewrites `.cargo-checksum.json` to the
    /// *patched* SHA256s (and inserts entries for patch-added files). With
    /// the original bytes restored, a stale checksum file makes the next
    /// `cargo build` of the vendored crate refuse with "checksum ... has
    /// changed" (see `cargo_check_fails_without_sidecar_fixup` in the
    /// cargo-build e2e). Rollback must resync the sidecar:
    /// restored files get their original hash back, and the entry for a
    /// patch-added (now deleted) file is removed entirely.
    #[tokio::test]
    async fn test_rollback_package_patch_cargo_resyncs_checksum_sidecar() {
        use sha2::{Digest, Sha256};
        fn sha256_hex(bytes: &[u8]) -> String {
            hex::encode(Sha256::digest(bytes))
        }

        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let pkg = pkg_dir.path();

        let original = b"pub fn hello() {}\n";
        let patched = b"pub fn hello() { /* patched */ }\n";
        let added = b"pub fn added() {}\n";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        // On-disk state is post-apply: patched source + patch-added file.
        tokio::fs::create_dir_all(pkg.join("src")).await.unwrap();
        tokio::fs::write(pkg.join("src/lib.rs"), patched)
            .await
            .unwrap();
        tokio::fs::write(pkg.join("src/new.rs"), added)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();

        // `.cargo-checksum.json` as apply's sidecar fixup left it: patched
        // hashes for the patched file, a fresh entry for the added file,
        // untouched entries and the `package` field preserved.
        let checksum_path = pkg.join(".cargo-checksum.json");
        let post_apply_checksum = serde_json::json!({
            "files": {
                "src/lib.rs": sha256_hex(patched),
                "src/new.rs": sha256_hex(added),
                "Cargo.toml": "ff".repeat(32),
            },
            "package": "tarball-hash-preserved",
        });
        tokio::fs::write(
            &checksum_path,
            serde_json::to_string_pretty(&post_apply_checksum).unwrap(),
        )
        .await
        .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "src/lib.rs".to_string(),
            PatchFileInfo {
                before_hash: before_hash.clone(),
                after_hash,
                mode: None,
            },
        );
        files.insert(
            "src/new.rs".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: compute_git_sha256_from_bytes(added),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:cargo/demo@1.0.0",
            pkg,
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success, "rollback failed: {:?}", result.error);
        assert_eq!(result.files_rolled_back.len(), 2);
        assert_eq!(
            tokio::fs::read(pkg.join("src/lib.rs")).await.unwrap(),
            original
        );
        assert!(tokio::fs::metadata(pkg.join("src/new.rs")).await.is_err());

        // The sidecar must reflect the rolled-back (original) state.
        let post: serde_json::Value =
            serde_json::from_str(&tokio::fs::read_to_string(&checksum_path).await.unwrap())
                .unwrap();
        let entries = post["files"].as_object().unwrap();
        assert_eq!(
            entries["src/lib.rs"].as_str().unwrap(),
            sha256_hex(original),
            "rollback must restore the original hash in .cargo-checksum.json \
             or cargo refuses to build the rolled-back crate"
        );
        assert!(
            entries.get("src/new.rs").is_none(),
            "the entry apply added for the patch-added file must be removed \
             once rollback deletes that file"
        );
        // Untouched entries and the package field survive the resync.
        assert_eq!(entries["Cargo.toml"].as_str().unwrap(), "ff".repeat(32));
        assert_eq!(post["package"].as_str().unwrap(), "tarball-hash-preserved");

        // And the result reports the resync as a sidecar record, the
        // rollback-side twin of `ApplyResult::sidecar`.
        let sidecar = result
            .sidecar
            .expect("cargo rollback must report a sidecar resync");
        assert_eq!(sidecar.ecosystem, "cargo");
        assert_eq!(sidecar.purl, "pkg:cargo/demo@1.0.0");
        assert_eq!(sidecar.files.len(), 1);
        assert_eq!(sidecar.files[0].path, ".cargo-checksum.json");
        assert!(sidecar.advisory.is_none());
    }

    /// A rollback that died after its last rename left every file original
    /// under a `.cargo-checksum.json` that still lists the patched hashes
    /// (and an entry for the patch-added file it deleted). The next
    /// rollback restores nothing and must still resync the checksum file;
    /// once it agrees, nothing is rewritten or reported.
    #[tokio::test]
    async fn test_rollback_rechecks_the_sidecar_of_an_already_original_package() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let pkg = pkg_dir.path();
        let (original, patched, added) = (b"original content", b"patched content", b"added");
        let sha256_hex = |bytes: &[u8]| crate::utils::digest::sha256_hex_of(bytes);
        tokio::fs::write(pkg.join("lib.rs"), original)
            .await
            .unwrap();
        let checksum_path = pkg.join(".cargo-checksum.json");
        let stale = serde_json::json!({
            "files": { "lib.rs": sha256_hex(patched), "new.rs": sha256_hex(added) },
            "package": "x",
        });
        tokio::fs::write(&checksum_path, stale.to_string())
            .await
            .unwrap();
        let files = HashMap::from([
            (
                "lib.rs".to_string(),
                PatchFileInfo {
                    before_hash: compute_git_sha256_from_bytes(original),
                    after_hash: compute_git_sha256_from_bytes(patched),
                    mode: None,
                },
            ),
            (
                "new.rs".to_string(),
                PatchFileInfo {
                    before_hash: String::new(),
                    after_hash: compute_git_sha256_from_bytes(added),
                    mode: None,
                },
            ),
        ]);
        let rollback = || {
            rollback_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:cargo/demo@1.0.0",
                pkg,
                &files,
                blobs_dir.path(),
                false,
            )
        };

        let result = rollback().await;
        assert!(result.success, "{:?}", result.error);
        assert!(result.files_rolled_back.is_empty());
        let post: serde_json::Value =
            serde_json::from_str(&tokio::fs::read_to_string(&checksum_path).await.unwrap())
                .unwrap();
        assert_eq!(
            post["files"],
            serde_json::json!({ "lib.rs": sha256_hex(original) })
        );
        let record = result.sidecar.expect("the repair is reported");
        assert_eq!(record.files[0].path, ".cargo-checksum.json");

        let again = rollback().await;
        assert!(again.success);
        assert!(again.sidecar.is_none(), "nothing left to repair");
    }

    /// A malformed `.cargo-checksum.json` cannot be resynced, so the
    /// rollback fails and the restored file is put back: the package stays
    /// patched, as its record says, instead of original sources under a
    /// checksum of the patched ones. The failure also rides an
    /// `Error`-severity `sidecar_fixup_failed` record, mirroring apply's
    /// boundary in `apply_package_patch`.
    #[tokio::test]
    async fn test_rollback_package_patch_cargo_sidecar_failure_keeps_the_package_patched() {
        use crate::patch::sidecars::{SidecarAdvisoryCode, SidecarSeverity};

        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let pkg = pkg_dir.path();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);

        tokio::fs::write(pkg.join("lib.rs"), patched).await.unwrap();
        tokio::fs::write(blobs_dir.path().join(&before_hash), original)
            .await
            .unwrap();
        tokio::fs::write(pkg.join(".cargo-checksum.json"), b"not json")
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "lib.rs".to_string(),
            PatchFileInfo {
                before_hash: before_hash.clone(),
                after_hash: compute_git_sha256_from_bytes(patched),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:cargo/demo@1.0.0",
            pkg,
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(!result.success, "a failed resync fails the rollback");
        assert!(result.files_rolled_back.is_empty());
        let error = result.error.expect("a failure names its cause");
        assert!(
            error.contains("sidecar resync failed") && error.contains(".cargo-checksum.json"),
            "{error}"
        );
        assert_eq!(
            tokio::fs::read(pkg.join("lib.rs")).await.unwrap(),
            patched,
            "the restored file must have been put back"
        );
        let names: Vec<String> = std::fs::read_dir(pkg)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".socket-"))
            .collect();
        assert!(names.is_empty(), "no stage may be left: {names:?}");
        let sidecar = result
            .sidecar
            .expect("failure must surface as a sidecar record");
        let advisory = sidecar
            .advisory
            .expect("failure record carries an advisory");
        assert_eq!(advisory.code, SidecarAdvisoryCode::SidecarFixupFailed);
        assert_eq!(advisory.severity, SidecarSeverity::Error);

        // Every file already original and the checksum file still broken:
        // nothing to restore, and the resync still cannot be made.
        tokio::fs::write(pkg.join("lib.rs"), original)
            .await
            .unwrap();
        let again = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:cargo/demo@1.0.0",
            pkg,
            &files,
            blobs_dir.path(),
            false,
        )
        .await;
        assert!(!again.success);
        assert!(again
            .error
            .is_some_and(|e| e.contains("sidecar resync failed")));
    }

    /// Retried partial rollback must not wedge cargo: a previous
    /// rollback that failed partway restored a.rs to its ORIGINAL bytes
    /// but returned before the resync boundary, leaving a.rs's
    /// `.cargo-checksum.json` entry at the PATCHED hash apply's fixup
    /// wrote. On the retry a.rs verifies `AlreadyOriginal` and is skipped
    /// by the restore loop — but it must still be included in the sidecar
    /// resync, or its entry stays patched-hash over original bytes and
    /// `cargo build` refuses the crate even though the retry reported
    /// success.
    #[tokio::test]
    async fn test_rollback_retry_resyncs_already_original_checksum_entries() {
        fn plain_sha256(b: &[u8]) -> String {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(b))
        }

        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let pkg = pkg_dir.path();

        // State left by the interrupted run: a.rs already restored to its
        // original bytes (no before-blob needed — AlreadyOriginal
        // short-circuits), b.rs still patched. The checksum carries the
        // PATCHED hashes apply's fixup wrote for both.
        tokio::fs::write(pkg.join("a.rs"), b"original a")
            .await
            .unwrap();
        tokio::fs::write(pkg.join("b.rs"), b"patched b")
            .await
            .unwrap();
        let checksum = serde_json::json!({
            "files": {
                "a.rs": plain_sha256(b"patched a"),
                "b.rs": plain_sha256(b"patched b"),
            },
            "package": "x",
        });
        tokio::fs::write(
            pkg.join(".cargo-checksum.json"),
            serde_json::to_string_pretty(&checksum).unwrap(),
        )
        .await
        .unwrap();

        // The retry has b's before-blob available.
        let b_before = compute_git_sha256_from_bytes(b"original b");
        tokio::fs::write(blobs_dir.path().join(&b_before), b"original b")
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "a.rs".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(b"original a"),
                after_hash: compute_git_sha256_from_bytes(b"patched a"),
                mode: None,
            },
        );
        files.insert(
            "b.rs".to_string(),
            PatchFileInfo {
                before_hash: b_before,
                after_hash: compute_git_sha256_from_bytes(b"patched b"),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:cargo/mycrate@1.0.0",
            pkg,
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(result.success, "retry must succeed: {:?}", result.error);
        assert_eq!(result.files_rolled_back, vec!["b.rs".to_string()]);

        let post: serde_json::Value = serde_json::from_str(
            &tokio::fs::read_to_string(pkg.join(".cargo-checksum.json"))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            post["files"]["b.rs"].as_str().unwrap(),
            plain_sha256(b"original b"),
            "the freshly restored file's entry must be resynced"
        );
        assert_eq!(
            post["files"]["a.rs"].as_str().unwrap(),
            plain_sha256(b"original a"),
            "an AlreadyOriginal file from the interrupted run must be \
             resynced too — a stale patched-hash entry wedges cargo build"
        );
    }

    /// SECURITY (blobs-dir entry type at verify): the before-blob probe
    /// must inspect the directory ENTRY, not the symlink target. The blobs
    /// directory only ever contains regular files the CLI wrote, but a
    /// symlink planted at `blobs/<hash>` — committable to a poisoned repo
    /// alongside the manifest, unlike the already-guarded escaping hash
    /// STRING — would re-open the same out-of-tree read the string guard
    /// blocks.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_verify_file_rollback_rejects_symlinked_blob_entry() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();

        // An out-of-tree file the symlinked "blob" resolves to.
        tokio::fs::write(root.path().join("secret.txt"), b"top secret contents\n")
            .await
            .unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        tokio::fs::write(pkg_dir.join("index.js"), patched)
            .await
            .unwrap();
        // A hex-named entry (passes the string guard) that is a symlink
        // escaping the blobs directory.
        std::os::unix::fs::symlink("../secret.txt", blobs_dir.join(&before_hash)).unwrap();

        let file_info = PatchFileInfo {
            before_hash,
            after_hash: compute_git_sha256_from_bytes(patched),
            mode: None,
        };

        let result = verify_file_rollback(&pkg_dir, "index.js", &file_info, &blobs_dir).await;
        assert_eq!(
            result.status,
            VerifyRollbackStatus::MissingBlob,
            "a symlinked blob entry must be refused, never followed"
        );
        assert!(
            result.message.unwrap().contains("not a regular file"),
            "message must say why the blob is unusable"
        );
    }

    /// SECURITY (intermediate symlink component): the relative-path guard
    /// lets `sub/x` through, and the entry-type checks only inspect the
    /// FINAL component — so a committed `blobs/sub -> <out of tree>`
    /// symlink plus a `beforeHash` of `sub/secret.txt` would read the
    /// out-of-tree file through the link and leak its content hash in the
    /// mismatch error. The 64-hex gate shared with the apply engine
    /// (`is_valid_blob_hash`) closes it: a hash can never carry a separator.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_refuses_before_hash_with_path_components() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();
        let secret = b"top secret contents\n";
        tokio::fs::write(root.path().join("secret.txt"), secret)
            .await
            .unwrap();
        std::os::unix::fs::symlink("..", blobs_dir.join("sub")).unwrap();

        let patched = b"patched content";
        tokio::fs::write(pkg_dir.join("index.js"), patched)
            .await
            .unwrap();
        let file_info = PatchFileInfo {
            before_hash: "sub/secret.txt".to_string(),
            after_hash: compute_git_sha256_from_bytes(patched),
            mode: None,
        };

        let verify = verify_file_rollback(&pkg_dir, "index.js", &file_info, &blobs_dir).await;
        assert_eq!(verify.status, VerifyRollbackStatus::MissingBlob);
        assert!(
            verify.message.as_deref().unwrap().contains("invalid hash"),
            "{verify:?}"
        );

        let mut files = HashMap::new();
        files.insert("index.js".to_string(), file_info);
        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            &pkg_dir,
            &files,
            &blobs_dir,
            false,
        )
        .await;
        assert!(!result.success);
        let err = result.error.unwrap();
        assert!(
            !err.contains(&compute_git_sha256_from_bytes(secret)),
            "the out-of-tree file's hash must never leak: {err}"
        );
        assert_eq!(
            tokio::fs::read(pkg_dir.join("index.js")).await.unwrap(),
            patched,
            "nothing is restored"
        );
    }

    /// The store fan-out merge: a failed copy fails the whole result with the
    /// `store copy … failed to roll back` note; a copy that restored fine
    /// but carries an ownership advisory keeps `success` and appends the
    /// advisory verbatim (it already names the copy's file path); a clean copy
    /// changes nothing.
    #[test]
    fn store_copy_fold_carries_advisories_and_failures() {
        let copy = Path::new("/store/pkg@1.0.0_peer");
        let clean = || RollbackResult {
            package_key: "pkg:npm/a@1.0.0".to_string(),
            package_path: "/store/pkg@1.0.0".to_string(),
            success: true,
            files_verified: vec![],
            files_rolled_back: vec![],
            error: None,
            sidecar: None,
        };

        let mut primary = clean();
        crate::patch::store_copies::fold(&mut primary, copy, clean());
        assert!(primary.success && primary.error.is_none());

        let advisory = "/store/pkg@1.0.0_peer/index.js: patched, but ownership could not be \
                        restored to uid 1 gid 2: EPERM";
        let mut primary = clean();
        crate::patch::store_copies::fold(
            &mut primary,
            copy,
            RollbackResult {
                error: Some(advisory.to_string()),
                ..clean()
            },
        );
        assert!(primary.success, "an advisory never fails the result");
        assert_eq!(primary.error.as_deref(), Some(advisory));

        let mut primary = clean();
        primary.error = Some("first".to_string());
        crate::patch::store_copies::fold(
            &mut primary,
            copy,
            RollbackResult {
                success: false,
                error: Some("boom".to_string()),
                ..clean()
            },
        );
        assert!(!primary.success);
        assert_eq!(
            primary.error.as_deref(),
            Some("first; store copy /store/pkg@1.0.0_peer failed to roll back: boom")
        );
    }

    /// SECURITY (symlinked blob entry at the read site): a poisoned repo
    /// that commits `blobs/<hex>` as a symlink to an out-of-tree file must
    /// fail the package rollback WITHOUT reading through the link: the
    /// hash-verify mismatch error would leak the target's git-sha256
    /// ("Got: <hash>") — the same oracle
    /// `test_rollback_package_patch_blob_hash_escape_blocked` pins — and a
    /// FIFO or device target would mean an unbounded read or a hang.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_package_patch_symlinked_blob_entry_blocked() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();

        let secret_content = b"top secret contents\n";
        tokio::fs::write(root.path().join("secret.txt"), secret_content)
            .await
            .unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        tokio::fs::write(pkg_dir.join("index.js"), patched)
            .await
            .unwrap();
        std::os::unix::fs::symlink("../secret.txt", blobs_dir.join(&before_hash)).unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: compute_git_sha256_from_bytes(patched),
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            &pkg_dir,
            &files,
            &blobs_dir,
            false,
        )
        .await;

        assert!(!result.success, "symlinked blob entry must be refused");
        assert!(result.files_rolled_back.is_empty());
        let err = result.error.unwrap();
        let secret_hash = compute_git_sha256_from_bytes(secret_content);
        assert!(
            !err.contains(&secret_hash),
            "error must not leak the out-of-tree file's content hash: {err}"
        );
        assert!(
            err.contains("not a regular file"),
            "unexpected error: {err}"
        );
        // The patched file must be untouched.
        assert_eq!(
            tokio::fs::read(pkg_dir.join("index.js")).await.unwrap(),
            patched
        );
    }

    /// SECURITY/robustness (FIFO blob entry): a FIFO planted at
    /// `blobs/<hash>` must be refused at verification, or the restore
    /// loop's blob read blocks forever waiting for a writer. The
    /// verify-time probe is stat-only, so this test cannot hang.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_verify_file_rollback_rejects_fifo_blob_entry() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();

        let status = std::process::Command::new("mkfifo")
            .arg(blobs_dir.path().join(&before_hash))
            .status()
            .expect("mkfifo must be runnable");
        assert!(status.success(), "mkfifo failed");

        let file_info = PatchFileInfo {
            before_hash,
            after_hash: compute_git_sha256_from_bytes(patched),
            mode: None,
        };

        let result =
            verify_file_rollback(pkg_dir.path(), "index.js", &file_info, blobs_dir.path()).await;
        assert_eq!(
            result.status,
            VerifyRollbackStatus::MissingBlob,
            "a FIFO blob entry must be refused — the restore read would hang forever"
        );
    }

    /// Fail-closed (new-file stat error): a non-NotFound stat error on the
    /// patch-added entry (here ELOOP from a self-referencing symlink as an
    /// intermediate path component) is an UNVERIFIABLE state and must block
    /// the rollback — only a true ENOENT means "already rolled back". A
    /// swallowed error here would mis-classify the entry `AlreadyOriginal`
    /// and the package rollback would claim success over a state it never
    /// inspected.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_verify_file_rollback_new_file_stat_error_fails_closed() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        // pkg/loop -> loop: resolving `loop` as an intermediate component of
        // `loop/added.js` hits ELOOP (root-immune, unlike an EACCES setup).
        std::os::unix::fs::symlink("loop", pkg_dir.path().join("loop")).unwrap();

        let file_info = PatchFileInfo {
            before_hash: String::new(),
            after_hash: compute_git_sha256_from_bytes(b"x"),
            mode: None,
        };

        let result = verify_file_rollback(
            pkg_dir.path(),
            "loop/added.js",
            &file_info,
            blobs_dir.path(),
        )
        .await;

        assert_ne!(
            result.status,
            VerifyRollbackStatus::AlreadyOriginal,
            "an unverifiable stat error must never be classified as already rolled back"
        );
        assert_eq!(result.status, VerifyRollbackStatus::NotFound);
        assert!(
            result
                .message
                .as_deref()
                .unwrap()
                .contains("Failed to stat file"),
            "message must carry the real stat error: {:?}",
            result.message
        );
    }

    /// Fail-closed (existing-entry hash error): when the manifest-keyed path
    /// exists but cannot be hashed — a DIRECTORY planted at the path is
    /// rejected by `open_regular_file` when verify hashes it (there is no
    /// separate existence probe) — verify must block with the real error,
    /// not fabricate a hash. The new-file twin of this branch is covered by
    /// the dangling-symlink test; this pins the non-empty-`beforeHash` route.
    #[tokio::test]
    async fn test_verify_file_rollback_hash_error_on_existing_entry_fails_closed() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        // A directory where the patched file should be.
        tokio::fs::create_dir(pkg_dir.path().join("index.js"))
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash: "aaa".to_string(),
            after_hash: "bbb".to_string(),
            mode: None,
        };

        let result =
            verify_file_rollback(pkg_dir.path(), "index.js", &file_info, blobs_dir.path()).await;

        assert_eq!(result.status, VerifyRollbackStatus::NotFound);
        assert!(
            result
                .message
                .as_deref()
                .unwrap()
                .contains("Failed to hash file"),
            "message must carry the real hash error: {:?}",
            result.message
        );
        assert!(
            result.current_hash.is_none(),
            "no fabricated hash on the error path"
        );
    }

    /// Blob READ failure at restore time: verify only ever STATS the blob
    /// (never opens it), so an unreadable blob (0o000 — partial GC, botched
    /// copy, wrong-uid write) verifies `Ready` and the failure surfaces in
    /// the restore loop's read. The error must name the blob, no file may be
    /// reported rolled back, and the patched file must be untouched.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_package_patch_unreadable_blob_fails_at_read() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: running as root, 0o000 does not block reads");
            return;
        }

        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();
        let blob_path = blobs_dir.path().join(&before_hash);
        tokio::fs::write(&blob_path, original).await.unwrap();
        // Blob present (verify's stat-only probe passes) but unreadable.
        tokio::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o000))
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: before_hash.clone(),
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(!result.success, "unreadable blob must fail the rollback");
        assert!(result.files_rolled_back.is_empty());
        let err = result.error.unwrap();
        assert!(
            err.contains("Failed to read blob"),
            "unexpected error: {err}"
        );
        assert!(
            err.contains(&before_hash),
            "error must name the unreadable blob: {err}"
        );
        // The patched file must be untouched.
        assert_eq!(
            tokio::fs::read(pkg_dir.path().join("index.js"))
                .await
                .unwrap(),
            patched
        );
    }

    /// Validate-before-write through the PACKAGE engine: verify never
    /// content-checks the blob (only lstat), so `blobs/<beforeHash>` holding
    /// wrong bytes verifies `Ready` — the corruption must then be caught by
    /// `apply_file_patch_at`'s in-memory hash check BEFORE any disk write. The
    /// user-facing contract: corrupt blob => rollback fails, the patched
    /// file is left byte-identical, and no stage/cow litter is dropped.
    /// Package-engine twin of
    /// `test_rollback_file_patch_hash_mismatch_leaves_file_intact`.
    #[tokio::test]
    async fn test_rollback_package_patch_corrupted_blob_refused_before_write() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();
        // Blob whose CONTENT does not match its name — verifies Ready.
        tokio::fs::write(blobs_dir.path().join(&before_hash), b"corrupted blob bytes")
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: before_hash.clone(),
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(!result.success, "a corrupted blob must fail the rollback");
        assert!(result.files_rolled_back.is_empty());
        let err = result.error.unwrap();
        assert!(
            err.contains("Hash verification failed"),
            "unexpected error: {err}"
        );
        // It names the cache entry and the command that replaces it.
        assert!(
            err.contains(&blobs_dir.path().join(&before_hash).display().to_string())
                && err.contains("`socket-patch repair`"),
            "unexpected error: {err}"
        );
        // The patched file must NOT have been overwritten with the bad bytes.
        assert_eq!(
            tokio::fs::read(pkg_dir.path().join("index.js"))
                .await
                .unwrap(),
            patched
        );
        // No staged temp file leaked into the package directory.
        let mut entries = tokio::fs::read_dir(pkg_dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.starts_with(".socket-stage-") && !name.starts_with(".socket-cow-"),
                "stage/cow litter leaked: {name}"
            );
        }
    }

    /// A package rollback changes nothing when a LATER file cannot be
    /// restored: with the before blob of the last file corrupt, the
    /// patch-added file sorted first is not deleted and the file before it
    /// is not restored, and the error names the file and its blob.
    #[tokio::test]
    async fn test_rollback_package_patch_later_file_failure_changes_nothing() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let hash = compute_git_sha256_from_bytes;

        let mut files = HashMap::new();
        tokio::fs::write(pkg_dir.path().join("a-added.js"), b"added")
            .await
            .unwrap();
        files.insert(
            "a-added.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: hash(b"added"),
                mode: None,
            },
        );
        for name in ["b.js", "c.js"] {
            let (original, patched) = (format!("original {name}"), format!("patched {name}"));
            tokio::fs::write(pkg_dir.path().join(name), &patched)
                .await
                .unwrap();
            let blob = if name == "c.js" {
                b"corrupted blob bytes".to_vec()
            } else {
                original.clone().into_bytes()
            };
            tokio::fs::write(blobs_dir.path().join(hash(original.as_bytes())), blob)
                .await
                .unwrap();
            files.insert(
                name.to_string(),
                PatchFileInfo {
                    before_hash: hash(original.as_bytes()),
                    after_hash: hash(patched.as_bytes()),
                    mode: None,
                },
            );
        }

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        assert!(!result.success);
        assert!(result.files_rolled_back.is_empty());
        let err = result.error.unwrap();
        assert!(
            err.contains("c.js") && err.contains(&hash(b"original c.js")),
            "the error must name the file and its blob: {err}"
        );
        let read = |name: &str| std::fs::read(pkg_dir.path().join(name)).unwrap();
        assert_eq!(read("a-added.js"), b"added");
        assert_eq!(read("b.js"), b"patched b.js");
        assert_eq!(read("c.js"), b"patched c.js");
        let mut names: Vec<String> = std::fs::read_dir(pkg_dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["a-added.js", "b.js", "c.js"],
            "no stage may be left"
        );
    }

    /// New-file delete failure surfaces: when the unlink itself fails the
    /// rollback must report the error, name the file, report nothing rolled
    /// back, and leave the entry in place. macOS-only trigger: `chflags
    /// uchg` on the parent directory blocks unlink with EPERM while
    /// `DirWriteGuard` no-ops (the owner-write bit is still set) — the one
    /// unprivileged deterministic route to this branch (Linux immutability
    /// needs CAP_LINUX_IMMUTABLE, and the guard already defeats 0o555).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn test_rollback_package_patch_new_file_delete_failure_surfaces() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let added = b"added by patch\n";
        let after_hash = compute_git_sha256_from_bytes(added);
        let path = pkg_dir.path().join("added.js");
        tokio::fs::write(&path, added).await.unwrap();

        let mut files = HashMap::new();
        files.insert(
            "added.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash,
                mode: None,
            },
        );

        // Make the parent directory immutable: reads (verify) still pass,
        // the unlink fails with EPERM.
        let status = std::process::Command::new("chflags")
            .arg("uchg")
            .arg(pkg_dir.path())
            .status()
            .expect("chflags must be runnable");
        assert!(status.success(), "chflags uchg failed");

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            blobs_dir.path(),
            false,
        )
        .await;

        // Clear the flag BEFORE any assert can panic, so the TempDir drops.
        let status = std::process::Command::new("chflags")
            .arg("nouchg")
            .arg(pkg_dir.path())
            .status()
            .expect("chflags must be runnable");
        assert!(status.success(), "chflags nouchg failed");

        assert!(!result.success, "a failed delete must fail the rollback");
        assert!(result.files_rolled_back.is_empty());
        let err = result.error.unwrap();
        assert!(
            err.contains("Failed to delete") && err.contains("added.js"),
            "error must say what could not be deleted: {err}"
        );
        // The entry survives — it must not be reported as removed.
        assert!(tokio::fs::symlink_metadata(&path).await.is_ok());
    }

    /// pnpm materializes one physical store copy per peer combination and
    /// apply writes a patch-ADDED file into every copy. Rollback must
    /// delete it from every copy too — including the heal case where the
    /// primary is already original and only a twin still carries the file
    /// (what an earlier single-copy rollback left behind).
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_package_patch_new_file_deleted_in_every_pnpm_peer_variant_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        let store = nm.join(".pnpm");

        let added = b"file added by the patch\n";
        let after_hash = compute_git_sha256_from_bytes(added);

        let variants = [
            store.join("foo@1.0.0(react@17.0.2)").join("node_modules"),
            store.join("foo@1.0.0(react@18.2.0)").join("node_modules"),
        ];
        for entry_nm in &variants {
            let pkg = entry_nm.join("foo");
            tokio::fs::create_dir_all(&pkg).await.unwrap();
            tokio::fs::write(
                pkg.join("package.json"),
                r#"{"name":"foo","version":"1.0.0"}"#,
            )
            .await
            .unwrap();
            tokio::fs::write(pkg.join("added.js"), added).await.unwrap();
        }
        // Importer root: the direct dep symlinks to ONE of the variants —
        // that is the primary the resolver hands rollback.
        std::os::unix::fs::symlink(variants[0].join("foo"), nm.join("foo")).unwrap();
        let primary = nm.join("foo");
        let twin_added = variants[1].join("foo").join("added.js");

        let mut files = HashMap::new();
        files.insert(
            "package/added.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/foo@1.0.0",
            &primary,
            &files,
            blobs_dir.path(),
            false,
        )
        .await;
        assert!(result.success, "expected success: {:?}", result.error);
        // The primary's delete under its manifest key, the twin's under its
        // on-disk path (the store fan-out qualifies copy records).
        assert_eq!(
            result.files_rolled_back,
            vec![
                "package/added.js".to_string(),
                twin_added.display().to_string(),
            ]
        );
        for entry_nm in &variants {
            assert!(
                tokio::fs::symlink_metadata(entry_nm.join("foo").join("added.js"))
                    .await
                    .is_err(),
                "the patch-added file must be deleted from EVERY store copy ({})",
                entry_nm.display()
            );
        }

        // Heal: primary already original, the twin still carries the file.
        tokio::fs::write(variants[1].join("foo").join("added.js"), added)
            .await
            .unwrap();
        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/foo@1.0.0",
            &primary,
            &files,
            blobs_dir.path(),
            false,
        )
        .await;
        assert!(result.success, "expected success: {:?}", result.error);
        assert!(
            tokio::fs::symlink_metadata(variants[1].join("foo").join("added.js"))
                .await
                .is_err(),
            "an already-original primary must still heal a patched twin"
        );
        // ...and report the heal (#756), not "already original".
        assert_eq!(
            result.files_rolled_back,
            vec![twin_added.display().to_string()]
        );
    }

    /// #361 / #332: rollback in one project must not restore the original
    /// bytes into a package directory shared with other projects (that
    /// would silently unpatch them). It fails closed, dry run included,
    /// and leaves the shared bytes as they are.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_refuses_shared_store_package_dir() {
        use crate::patch::shared_store::test_support::{make_pdm_cache_entry, make_pnpm_gvs};
        for (pdm, purl) in [
            (false, "pkg:npm/left-pad@1.3.0"),
            (true, "pkg:pypi/urllib3@1.26.18"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let store_pkg = if pdm {
                make_pdm_cache_entry(root.path())
            } else {
                make_pnpm_gvs(root.path())
            };
            let original = b"original shared bytes".to_vec();
            let patched = b"PATCHED shared bytes".to_vec();
            std::fs::write(store_pkg.join("index.js"), &patched).unwrap();
            let install_dir = root.path().join("a").join("install");
            std::fs::create_dir_all(&install_dir).unwrap();
            let link = install_dir.join(store_pkg.file_name().unwrap());
            std::os::unix::fs::symlink(&store_pkg, &link).unwrap();
            // What the crawlers hand rollback: the linked package dir for
            // npm, but `site-packages` (keys `<pkg>/<file>`) for PyPI.
            let (pkg_root, key) = if pdm {
                (install_dir.clone(), "urllib3/index.js")
            } else {
                (link.clone(), "index.js")
            };
            let blobs = root.path().join("blobs");
            std::fs::create_dir_all(&blobs).unwrap();
            let before_hash = compute_git_sha256_from_bytes(&original);
            std::fs::write(blobs.join(&before_hash), &original).unwrap();
            let mut files = HashMap::new();
            files.insert(
                key.to_string(),
                PatchFileInfo {
                    before_hash,
                    after_hash: compute_git_sha256_from_bytes(&patched),
                    mode: None,
                },
            );
            for dry_run in [true, false] {
                let result = rollback_package_patch(
                    crate::utils::repo_root::ReadScope::Workspace,
                    purl,
                    &pkg_root,
                    &files,
                    &blobs,
                    dry_run,
                )
                .await;
                assert!(!result.success, "{purl} dry_run={dry_run}: must refuse");
                let err = result.error.unwrap_or_default();
                assert!(
                    err.contains(crate::patch::shared_store::SHARED_STORE_REFUSAL_MARKER),
                    "{purl}: {err}"
                );
            }
            assert_eq!(std::fs::read(store_pkg.join("index.js")).unwrap(), patched);

            // Already original: nothing to write, so nothing to refuse.
            std::fs::write(store_pkg.join("index.js"), &original).unwrap();
            let result = rollback_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                purl,
                &pkg_root,
                &files,
                &blobs,
                false,
            )
            .await;
            assert!(result.success, "{purl}: {:?}", result.error);
        }
    }

    /// #626: rollback must not write the upstream original over first-party
    /// source a `node_modules` link points at (left patched by an apply
    /// from before the guard). Refused, dry run included, bytes kept.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rollback_refuses_node_modules_link_to_first_party_source() {
        let root = tempfile::tempdir().unwrap();
        let ws = root.path().join("ws");
        let nm = ws.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        let member = ws.join("packages").join("left-pad");
        std::fs::create_dir_all(&member).unwrap();
        std::os::unix::fs::symlink("../packages/left-pad", nm.join("left-pad")).unwrap();
        let original = b"upstream original".to_vec();
        let patched = b"upstream PATCHED".to_vec();
        std::fs::write(member.join("index.js"), &patched).unwrap();
        let blobs = root.path().join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        let before_hash = compute_git_sha256_from_bytes(&original);
        std::fs::write(blobs.join(&before_hash), &original).unwrap();
        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: compute_git_sha256_from_bytes(&patched),
                mode: None,
            },
        );
        for dry_run in [true, false] {
            let result = rollback_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/left-pad@1.3.0",
                &nm.join("left-pad"),
                &files,
                &blobs,
                dry_run,
            )
            .await;
            assert!(!result.success, "dry_run={dry_run}: must refuse");
            let err = result.error.unwrap_or_default();
            assert!(
                err.contains(crate::patch::shared_store::LINKED_SOURCE_REFUSAL_MARKER),
                "{err}"
            );
        }
        assert_eq!(std::fs::read(member.join("index.js")).unwrap(), patched);
    }

    /// #819: rolling a modified `.py` file back to its original bytes
    /// removes the bytecode compiled from the patched source, or a
    /// same-size patch rolled back in the same second keeps running.
    #[tokio::test]
    async fn test_rollback_modified_py_removes_stale_bytecode() {
        let site = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let original = b"AUTHOR = 'original'\n";
        let patched = b"AUTHOR = 'patchedX'\n";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);
        tokio::fs::write(blobs.path().join(&before_hash), original)
            .await
            .unwrap();
        let cache = site.path().join("pkg/__pycache__");
        tokio::fs::create_dir_all(&cache).await.unwrap();
        tokio::fs::write(site.path().join("pkg/mod.py"), patched)
            .await
            .unwrap();
        tokio::fs::write(cache.join("mod.cpython-311.pyc"), b"pyc")
            .await
            .unwrap();
        tokio::fs::write(cache.join("other.cpython-311.pyc"), b"pyc")
            .await
            .unwrap();
        let mut files = HashMap::new();
        files.insert(
            "pkg/mod.py".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash,
                mode: None,
            },
        );

        let result = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:pypi/pkg@1.0.0",
            site.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;

        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            std::fs::read(site.path().join("pkg/mod.py")).unwrap(),
            original
        );
        assert!(!cache.join("mod.cpython-311.pyc").exists());
        assert!(cache.join("other.cpython-311.pyc").exists());
    }

    /// Regression (#1756): an npm-fixed bin (CRLF shebang in the tarball,
    /// LF on disk) at its patched content rolls back to npm's form of the
    /// original, and is then already original.
    #[tokio::test]
    async fn rollback_restores_npm_fixed_bin() {
        let before: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(1);\r\n";
        let after: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(2);\r\n";
        let pkg = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let before_hash = compute_git_sha256_from_bytes(before);
        tokio::fs::write(blobs.path().join(&before_hash), before)
            .await
            .unwrap();
        tokio::fs::write(
            pkg.path().join("cli.js"),
            b"#!/usr/bin/env node\nconsole.log(2);\r\n",
        )
        .await
        .unwrap();
        let files = HashMap::from([(
            "package/cli.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: compute_git_sha256_from_bytes(after),
                mode: None,
            },
        )]);
        let res = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/x@1.0.0",
            pkg.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert_eq!(res.files_rolled_back, vec!["package/cli.js".to_string()]);
        assert_eq!(
            tokio::fs::read(pkg.path().join("cli.js")).await.unwrap(),
            b"#!/usr/bin/env node\nconsole.log(1);\r\n"
        );
        let again = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/x@1.0.0",
            pkg.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;
        assert!(again.success, "{again:?}");
        assert!(again.files_rolled_back.is_empty(), "{again:?}");
    }

    /// Regression (#1791): a bin v5.0.1 patched with the raw CRLF bytes
    /// rolls back to npm's runnable form of the original, the bytes
    /// `npm install` wrote, not the CRLF tarball bytes.
    #[tokio::test]
    async fn rollback_of_raw_crlf_bin_restores_npm_form() {
        let before: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(1);\r\n";
        let after: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(2);\r\n";
        let root = tempfile::tempdir().unwrap();
        // npm linked the bin, so it ran `fixBin` on it at install.
        let pkg = root.path().join("node_modules/x");
        std::fs::create_dir_all(root.path().join("node_modules/.bin")).unwrap();
        std::fs::write(
            root.path().join("node_modules/.bin/x"),
            b"node \"$basedir/../x/cli.js\" \"$@\"",
        )
        .unwrap();
        std::fs::create_dir_all(&pkg).unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let before_hash = compute_git_sha256_from_bytes(before);
        tokio::fs::write(blobs.path().join(&before_hash), before)
            .await
            .unwrap();
        tokio::fs::write(
            pkg.join("package.json"),
            br#"{"name":"x","version":"1.0.0","bin":"cli.js"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(pkg.join("cli.js"), after).await.unwrap();
        let files = HashMap::from([(
            "package/cli.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: compute_git_sha256_from_bytes(after),
                mode: None,
            },
        )]);
        let res = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/x@1.0.0",
            &pkg,
            &files,
            blobs.path(),
            false,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert_eq!(
            tokio::fs::read(pkg.join("cli.js")).await.unwrap(),
            b"#!/usr/bin/env node\nconsole.log(1);\r\n"
        );
    }

    /// Regression (#1791): a bin an earlier rollback left with the raw
    /// CRLF original is rewritten in npm's runnable form when the before
    /// blob is there, and left alone, as already original, when it isn't.
    #[tokio::test]
    async fn rollback_rewrites_raw_crlf_original_bin() {
        let before: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(1);\r\n";
        let after: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(2);\r\n";
        let before_hash = compute_git_sha256_from_bytes(before);
        let files = HashMap::from([(
            "package/cli.js".to_string(),
            PatchFileInfo {
                before_hash: before_hash.clone(),
                after_hash: compute_git_sha256_from_bytes(after),
                mode: None,
            },
        )]);
        for with_blob in [true, false] {
            let root = tempfile::tempdir().unwrap();
            // npm linked the bin, so it ran `fixBin` on it at install.
            let pkg = root.path().join("node_modules/x");
            std::fs::create_dir_all(root.path().join("node_modules/.bin")).unwrap();
            std::fs::write(
                root.path().join("node_modules/.bin/x"),
                b"node \"$basedir/../x/cli.js\" \"$@\"",
            )
            .unwrap();
            std::fs::create_dir_all(&pkg).unwrap();
            let blobs = tempfile::tempdir().unwrap();
            if with_blob {
                tokio::fs::write(blobs.path().join(&before_hash), before)
                    .await
                    .unwrap();
            }
            tokio::fs::write(
                pkg.join("package.json"),
                br#"{"name":"x","version":"1.0.0","bin":"cli.js"}"#,
            )
            .await
            .unwrap();
            tokio::fs::write(pkg.join("cli.js"), before).await.unwrap();
            let res = rollback_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/x@1.0.0",
                &pkg,
                &files,
                blobs.path(),
                false,
            )
            .await;
            assert!(res.success, "{with_blob}: {res:?}");
            let expected: &[u8] = if with_blob {
                b"#!/usr/bin/env node\nconsole.log(1);\r\n"
            } else {
                before
            };
            assert_eq!(
                tokio::fs::read(pkg.join("cli.js")).await.unwrap(),
                expected,
                "{with_blob}"
            );
        }
    }

    /// Regression (#1756): a bin the patch added, installed by npm in its
    /// LF-shebang form, rolls back (is deleted) like the exact bytes.
    #[tokio::test]
    async fn rollback_deletes_npm_fixed_added_bin() {
        let pkg = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        tokio::fs::write(
            pkg.path().join("cli.js"),
            b"#!/usr/bin/env node\nnew();\r\n",
        )
        .await
        .unwrap();
        let files = HashMap::from([(
            "package/cli.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: compute_git_sha256_from_bytes(b"#!/usr/bin/env node\r\nnew();\r\n"),
                mode: None,
            },
        )]);
        let res = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/x@1.0.0",
            pkg.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert!(!pkg.path().join("cli.js").exists());
    }

    /// Regression (Bugbot on #1757): a patch whose patched bin already has
    /// an LF shebang is applied over npm's form of a CRLF original and
    /// written as recorded. Rolling it back restores npm's LF form, not
    /// the CRLF tarball bytes `env` can't run.
    #[tokio::test]
    async fn rollback_of_lf_patched_bin_restores_npm_form() {
        let before: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(1);\r\n";
        let after: &[u8] = b"#!/usr/bin/env node\nconsole.log(2);\n";
        let pkg = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let before_hash = compute_git_sha256_from_bytes(before);
        tokio::fs::write(blobs.path().join(&before_hash), before)
            .await
            .unwrap();
        tokio::fs::write(pkg.path().join("cli.js"), after)
            .await
            .unwrap();
        let files = HashMap::from([(
            "package/cli.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: compute_git_sha256_from_bytes(after),
                mode: None,
            },
        )]);
        let res = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/x@1.0.0",
            pkg.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert_eq!(
            tokio::fs::read(pkg.path().join("cli.js")).await.unwrap(),
            b"#!/usr/bin/env node\nconsole.log(1);\r\n"
        );
    }

    /// Outside npm, a rollback restores the recorded original exactly.
    #[tokio::test]
    async fn rollback_outside_npm_restores_exact_bytes() {
        let before: &[u8] = b"#!/usr/bin/env python\r\nprint(1)\r\n";
        let after: &[u8] = b"#!/usr/bin/env python\nprint(2)\n";
        let pkg = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let before_hash = compute_git_sha256_from_bytes(before);
        tokio::fs::write(blobs.path().join(&before_hash), before)
            .await
            .unwrap();
        tokio::fs::write(pkg.path().join("cli.py"), after)
            .await
            .unwrap();
        let files = HashMap::from([(
            "cli.py".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: compute_git_sha256_from_bytes(after),
                mode: None,
            },
        )]);
        let res = rollback_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:pypi/x@1.0.0",
            pkg.path(),
            &files,
            blobs.path(),
            false,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert_eq!(
            tokio::fs::read(pkg.path().join("cli.py")).await.unwrap(),
            before
        );
    }
}
