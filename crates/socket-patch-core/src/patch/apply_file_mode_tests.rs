//! A patch entry's `mode` (see [`FileMode`]): a file is patched by its
//! permission bits as well as its content, and patching it clears the
//! group-write and other-write bits the mode does not grant, nothing else.

use std::collections::HashMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::*;
use crate::manifest::schema::FileMode;
use crate::patch::rollback::{rollback_package_patch, verify_file_rollback, VerifyRollbackStatus};
use crate::utils::repo_root::ReadScope;

const PURL: &str = "pkg:npm/test@1.0.0";
const FILE: &str = "lib/a.rb";

fn hash(bytes: &[u8]) -> String {
    compute_git_sha256_from_bytes(bytes)
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn entry(before: &[u8], after: &[u8], mode: Option<&str>) -> PatchFileInfo {
    PatchFileInfo {
        before_hash: hash(before),
        after_hash: hash(after),
        mode: mode.map(|m| FileMode::parse(m).unwrap()),
    }
}

/// A package dir holding [`FILE`] with `content` at `mode`, and an empty
/// blobs dir.
fn package(content: &[u8], mode: u32) -> (tempfile::TempDir, tempfile::TempDir) {
    let pkg = tempfile::tempdir().unwrap();
    let path = pkg.path().join(FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, content).unwrap();
    chmod(&path, mode);
    (pkg, tempfile::tempdir().unwrap())
}

fn one(info: PatchFileInfo) -> HashMap<String, PatchFileInfo> {
    HashMap::from([(FILE.to_string(), info)])
}

async fn apply(
    pkg: &Path,
    blobs: &Path,
    files: &HashMap<String, PatchFileInfo>,
    dry_run: bool,
) -> ApplyResult {
    apply_package_patch(
        ReadScope::Workspace,
        PURL,
        pkg,
        files,
        &PatchSources::blobs_only(blobs),
        dry_run,
        MismatchPolicy::Strict,
    )
    .await
}

const CODE: &[u8] = b"module Octopoller; end\n";

/// The reported case: the fix leaves the content as it is, and the file
/// was installed world-writable. It is not patched until the bits go;
/// patching it needs no blob, changes no byte and is reported as a change
/// to the permissions; a second run finds nothing to do.
#[tokio::test]
async fn unchanged_content_under_a_world_writable_mode_is_patched_by_its_bits() {
    let (pkg, blobs) = package(CODE, 0o666);
    let path = pkg.path().join(FILE);
    let files = one(entry(CODE, CODE, Some("0644")));

    let verify = verify_file_patch(pkg.path(), FILE, &files[FILE]).await;
    assert_eq!(verify.status, VerifyStatus::Ready);
    assert!(verify.permissions_only);
    assert_eq!(verify.target_hash.as_deref(), Some(hash(CODE).as_str()));

    let result = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.files_patched, [FILE]);
    assert_eq!(result.applied_via[FILE], AppliedVia::Permissions);
    assert_eq!(result.error, None);
    assert_eq!(mode_of(&path), 0o644);
    assert_eq!(std::fs::read(&path).unwrap(), CODE);

    let verify = verify_file_patch(pkg.path(), FILE, &files[FILE]).await;
    assert_eq!(verify.status, VerifyStatus::AlreadyPatched);
    assert!(!verify.permissions_only);
    let again = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(again.success, "{:?}", again.error);
    assert!(again.files_patched.is_empty(), "{:?}", again.files_patched);
    assert_eq!(mode_of(&path), 0o644);
}

/// Only write bits are cleared, and only those the mode lacks: an
/// executable keeps every execute bit, and a mode that grants group write
/// keeps a group-writable file as it is.
#[tokio::test]
async fn only_the_write_bits_the_mode_lacks_are_cleared() {
    for (held, mode, expected) in [
        (0o777, "0755", 0o755),
        (0o666, "0644", 0o644),
        (0o664, "0644", 0o644),
        (0o646, "0644", 0o644),
        (0o666, "0664", 0o664),
        (0o757, "0755", 0o755),
    ] {
        let (pkg, blobs) = package(CODE, held);
        let files = one(entry(CODE, CODE, Some(mode)));
        let result = apply(pkg.path(), blobs.path(), &files, false).await;
        assert!(result.success, "{held:o} under {mode}: {:?}", result.error);
        assert_eq!(result.files_patched, [FILE], "{held:o} under {mode}");
        assert_eq!(
            mode_of(&pkg.path().join(FILE)),
            expected,
            "{held:o} under {mode}"
        );
    }
}

/// A file with no excess write bit is patched as it is, whatever else its
/// mode says: read-only, owner-only, group-writable under a mode that
/// grants it, setuid. Nothing is written, so it keeps its inode.
#[tokio::test]
async fn a_file_without_excess_write_bits_is_left_untouched() {
    for (held, mode) in [
        (0o644, "0644"),
        (0o444, "0644"),
        (0o600, "0644"),
        (0o400, "0644"),
        (0o640, "0644"),
        (0o755, "0755"),
        (0o500, "0755"),
        (0o664, "0664"),
        (0o4755, "0755"),
        // The mode bounds write bits only: an execute bit it lacks stays.
        (0o755, "0644"),
    ] {
        let (pkg, blobs) = package(CODE, held);
        let path = pkg.path().join(FILE);
        let inode = std::fs::metadata(&path).unwrap().ino();
        let files = one(entry(CODE, CODE, Some(mode)));

        let verify = verify_file_patch(pkg.path(), FILE, &files[FILE]).await;
        assert_eq!(
            verify.status,
            VerifyStatus::AlreadyPatched,
            "{held:o} under {mode}"
        );
        let result = apply(pkg.path(), blobs.path(), &files, false).await;
        assert!(result.success, "{held:o} under {mode}: {:?}", result.error);
        assert!(result.files_patched.is_empty(), "{held:o} under {mode}");
        assert_eq!(mode_of(&path), held, "{held:o} under {mode}");
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            inode,
            "{held:o} under {mode}"
        );
    }
}

/// The bits a mode says nothing about survive the change: setuid stays on
/// a file that loses its other-write bit.
#[tokio::test]
async fn special_bits_survive_the_cleared_write_bits() {
    let (pkg, blobs) = package(CODE, 0o4757);
    let path = pkg.path().join(FILE);
    // Not every filesystem lets an unprivileged owner keep setuid.
    if mode_of(&path) != 0o4757 {
        return;
    }
    let files = one(entry(CODE, CODE, Some("0755")));
    let result = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(mode_of(&path), 0o4755);
}

/// An entry without a mode is patched by its content alone, as before:
/// the patched bytes are patched at any mode, and a content change keeps
/// the mode the file had, bit for bit.
#[tokio::test]
async fn an_entry_without_a_mode_never_looks_at_the_bits() {
    let (pkg, blobs) = package(CODE, 0o666);
    let path = pkg.path().join(FILE);
    let patched: &[u8] = b"module Octopoller; VERSION = 1; end\n";
    std::fs::write(blobs.path().join(hash(patched)), patched).unwrap();
    let files = one(entry(CODE, patched, None));

    let result = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.applied_via[FILE], AppliedVia::Blob);
    assert_eq!(std::fs::read(&path).unwrap(), patched);
    assert_eq!(mode_of(&path), 0o666);

    let verify = verify_file_patch(pkg.path(), FILE, &files[FILE]).await;
    assert_eq!(verify.status, VerifyStatus::AlreadyPatched);
}

/// A content change under a mode does both in the one rename: the patched
/// bytes arrive without the excess bits, written from the blob.
#[tokio::test]
async fn a_content_change_with_a_mode_writes_the_blob_without_the_bits() {
    let (pkg, blobs) = package(CODE, 0o666);
    let path = pkg.path().join(FILE);
    let patched: &[u8] = b"module Octopoller; VERSION = 1; end\n";
    std::fs::write(blobs.path().join(hash(patched)), patched).unwrap();
    let files = one(entry(CODE, patched, Some("0644")));

    let verify = verify_file_patch(pkg.path(), FILE, &files[FILE]).await;
    assert_eq!(verify.status, VerifyStatus::Ready);
    assert!(!verify.permissions_only);

    let result = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.applied_via[FILE], AppliedVia::Blob);
    assert_eq!(std::fs::read(&path).unwrap(), patched);
    assert_eq!(mode_of(&path), 0o644);
}

/// The patched bytes an earlier release wrote, still under the mode the
/// installer gave the file: content done, bits to go.
#[tokio::test]
async fn patched_bytes_left_under_excess_bits_are_finished() {
    let patched: &[u8] = b"module Octopoller; VERSION = 1; end\n";
    let (pkg, blobs) = package(patched, 0o666);
    let files = one(entry(CODE, patched, Some("0644")));

    let verify = verify_file_patch(pkg.path(), FILE, &files[FILE]).await;
    assert_eq!(verify.status, VerifyStatus::Ready);
    assert!(verify.permissions_only);

    // No blob is stored: the file is replaced with the bytes it holds.
    let result = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.applied_via[FILE], AppliedVia::Permissions);
    assert_eq!(mode_of(&pkg.path().join(FILE)), 0o644);
}

/// The bits are cleared by replacing the directory entry, never by a
/// chmod of the inode: a second link to the file (a package manager's
/// store) keeps its mode and its bytes.
#[tokio::test]
async fn a_hard_linked_copy_is_replaced_not_changed_in_place() {
    let (pkg, blobs) = package(CODE, 0o666);
    let path = pkg.path().join(FILE);
    let store = tempfile::tempdir_in(pkg.path().parent().unwrap()).unwrap();
    let stored = store.path().join("a.rb");
    std::fs::hard_link(&path, &stored).unwrap();
    let files = one(entry(CODE, CODE, Some("0644")));

    let result = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(mode_of(&path), 0o644);
    assert_eq!(mode_of(&stored), 0o666);
    assert_eq!(std::fs::read(&stored).unwrap(), CODE);
    assert_ne!(
        std::fs::metadata(&path).unwrap().ino(),
        std::fs::metadata(&stored).unwrap().ino()
    );
}

/// A dry run reports the file as one to patch and changes nothing.
#[tokio::test]
async fn a_dry_run_changes_no_bit() {
    let (pkg, blobs) = package(CODE, 0o666);
    let files = one(entry(CODE, CODE, Some("0644")));
    let result = apply(pkg.path(), blobs.path(), &files, true).await;
    assert!(result.success, "{:?}", result.error);
    assert!(result.files_patched.is_empty());
    assert_eq!(result.files_verified[0].status, VerifyStatus::Ready);
    assert_eq!(mode_of(&pkg.path().join(FILE)), 0o666);
}

/// A file the patch adds, present with the patched bytes under excess
/// bits, is the patch's own file: not the collision with foreign content
/// that an existing file under a new-file entry otherwise is.
#[tokio::test]
async fn an_added_file_with_the_patched_bytes_is_not_a_collision() {
    let (pkg, blobs) = package(CODE, 0o666);
    let files = one(PatchFileInfo {
        before_hash: String::new(),
        after_hash: hash(CODE),
        mode: FileMode::parse("0644"),
    });
    let result = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.applied_via[FILE], AppliedVia::Permissions);
    assert_eq!(mode_of(&pkg.path().join(FILE)), 0o644);
}

/// A package with several entries stages them all before the first
/// rename: one content change and one permission change land together,
/// and an entry that is done stays out of the report.
#[tokio::test]
async fn content_and_permission_changes_land_in_one_write() {
    let (pkg, blobs) = package(CODE, 0o666);
    let other = pkg.path().join("lib/b.rb");
    std::fs::write(&other, b"old").unwrap();
    chmod(&other, 0o644);
    let done = pkg.path().join("lib/c.rb");
    std::fs::write(&done, CODE).unwrap();
    chmod(&done, 0o644);
    std::fs::write(blobs.path().join(hash(b"new")), b"new").unwrap();
    let files = HashMap::from([
        (FILE.to_string(), entry(CODE, CODE, Some("0644"))),
        ("lib/b.rb".to_string(), entry(b"old", b"new", None)),
        ("lib/c.rb".to_string(), entry(CODE, CODE, Some("0644"))),
    ]);

    let result = apply(pkg.path(), blobs.path(), &files, false).await;
    assert!(result.success, "{:?}", result.error);
    let mut patched = result.files_patched.clone();
    patched.sort();
    assert_eq!(patched, [FILE, "lib/b.rb"]);
    assert_eq!(result.applied_via[FILE], AppliedVia::Permissions);
    assert_eq!(result.applied_via["lib/b.rb"], AppliedVia::Blob);
    assert_eq!(mode_of(&pkg.path().join(FILE)), 0o644);
    assert_eq!(std::fs::read(&other).unwrap(), b"new");
}

/// A rollback restores content and never gives a write bit back: an entry
/// whose content the patch left alone has nothing to restore, and a
/// restored file keeps the mode the patch left it with.
#[tokio::test]
async fn a_rollback_keeps_the_cleared_bits() {
    // Content unchanged: already the original.
    let (pkg, blobs) = package(CODE, 0o666);
    let path = pkg.path().join(FILE);
    let files = one(entry(CODE, CODE, Some("0644")));
    assert!(apply(pkg.path(), blobs.path(), &files, false).await.success);
    let verify = verify_file_rollback(pkg.path(), FILE, &files[FILE], blobs.path()).await;
    assert_eq!(verify.status, VerifyRollbackStatus::AlreadyOriginal);
    let rolled = rollback_package_patch(
        ReadScope::Workspace,
        PURL,
        pkg.path(),
        &files,
        blobs.path(),
        false,
    )
    .await;
    assert!(rolled.success, "{:?}", rolled.error);
    assert_eq!(mode_of(&path), 0o644);
    assert_eq!(std::fs::read(&path).unwrap(), CODE);

    // Content changed: the bytes go back, the bits do not.
    let (pkg, blobs) = package(CODE, 0o666);
    let path = pkg.path().join(FILE);
    let patched: &[u8] = b"patched\n";
    std::fs::write(blobs.path().join(hash(patched)), patched).unwrap();
    std::fs::write(blobs.path().join(hash(CODE)), CODE).unwrap();
    let files = one(entry(CODE, patched, Some("0644")));
    assert!(apply(pkg.path(), blobs.path(), &files, false).await.success);
    let rolled = rollback_package_patch(
        ReadScope::Workspace,
        PURL,
        pkg.path(),
        &files,
        blobs.path(),
        false,
    )
    .await;
    assert!(rolled.success, "{:?}", rolled.error);
    assert_eq!(std::fs::read(&path).unwrap(), CODE);
    assert_eq!(mode_of(&path), 0o644);
}

/// An entry whose `mode` is `raw` JSON, a value this release cannot read.
fn unreadable_entry(before: &[u8], after: &[u8], raw: &str) -> PatchFileInfo {
    let info: PatchFileInfo = serde_json::from_str(&format!(
        r#"{{"beforeHash":"{}","afterHash":"{}","mode":{raw}}}"#,
        hash(before),
        hash(after)
    ))
    .unwrap();
    assert!(!info.mode.as_ref().unwrap().is_readable(), "{raw}");
    info
}

/// A file whose entry has a mode this release cannot read is neither
/// patched nor patchable, whatever it holds and whatever policy is asked
/// for: the patch fails with its own code before anything is written,
/// and that includes the files of the patch whose entries are fine.
#[tokio::test]
async fn a_mode_this_release_cannot_read_fails_its_patch_and_writes_nothing() {
    const OTHER: &str = "lib/b.rb";
    let patched: &[u8] = b"module Octopoller; VERSION = 1; end\n";
    for raw in [r#""644""#, r#""0o644""#, "420", r#""u=rw,go=r""#] {
        for (held, held_mode, before, after) in [
            // The fix is the bits alone, and the file is world-writable.
            (CODE, 0o666, CODE, CODE),
            // The same file with nothing to clear.
            (CODE, 0o644, CODE, CODE),
            // A content change still to make, and one already made.
            (CODE, 0o666, CODE, patched),
            (patched, 0o644, CODE, patched),
        ] {
            let (pkg, blobs) = package(held, held_mode);
            let path = pkg.path().join(FILE);
            let other = pkg.path().join(OTHER);
            std::fs::write(&other, CODE).unwrap();
            chmod(&other, 0o666);
            std::fs::write(blobs.path().join(hash(patched)), patched).unwrap();
            let files = HashMap::from([
                (FILE.to_string(), unreadable_entry(before, after, raw)),
                (OTHER.to_string(), entry(CODE, patched, Some("0644"))),
            ]);
            let inode = std::fs::metadata(&path).unwrap().ino();
            let case = format!("{raw} over {held_mode:o}");

            let verify = verify_file_patch(pkg.path(), FILE, &files[FILE]).await;
            assert_eq!(verify.status, VerifyStatus::UnreadableMode, "{case}");
            assert!(!verify.permissions_only, "{case}");
            let message = verify.message.unwrap();
            assert!(message.contains(raw), "{case}: {message}");

            for policy in [
                MismatchPolicy::Strict,
                MismatchPolicy::Warn,
                MismatchPolicy::Force,
            ] {
                for dry_run in [true, false] {
                    let result = apply_package_patch(
                        ReadScope::Workspace,
                        PURL,
                        pkg.path(),
                        &files,
                        &PatchSources::blobs_only(blobs.path()),
                        dry_run,
                        policy,
                    )
                    .await;
                    assert!(!result.success, "{case} {policy:?}");
                    assert_eq!(
                        result.failure_cause(),
                        Some(ApplyFailureCause::Coded(UNREADABLE_FILE_MODE)),
                        "{case} {policy:?}"
                    );
                    assert!(result.files_patched.is_empty(), "{case} {policy:?}");
                    let error = result.error.unwrap();
                    assert!(error.contains(FILE) && error.contains(raw), "{error}");
                }
            }
            assert_eq!(std::fs::read(&path).unwrap(), held, "{case}");
            assert_eq!(mode_of(&path), held_mode, "{case}");
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode, "{case}");
            assert_eq!(std::fs::read(&other).unwrap(), CODE, "{case}");
            assert_eq!(mode_of(&other), 0o666, "{case}");
        }
    }
}

/// A mode that cannot be read does not hide what the content says: a
/// file holding neither side of the entry is still a mismatch and a
/// missing one still missing, which is how a release variant that is not
/// the installed one is told from one that is.
#[tokio::test]
async fn a_mode_that_cannot_be_read_leaves_content_mismatches_as_they_are() {
    let (pkg, _blobs) = package(b"something else\n", 0o644);
    let info = unreadable_entry(CODE, b"patched\n", r#""644""#);
    let verify = verify_file_patch(pkg.path(), FILE, &info).await;
    assert_eq!(verify.status, VerifyStatus::HashMismatch);
    let verify = verify_file_patch(pkg.path(), "lib/missing.rb", &info).await;
    assert_eq!(verify.status, VerifyStatus::NotFound);
}

/// Rollback restores content and never reads the mode, so it works on a
/// patch whose mode this release cannot read.
#[tokio::test]
async fn a_patch_with_a_mode_that_cannot_be_read_still_rolls_back() {
    let patched: &[u8] = b"patched\n";
    let (pkg, blobs) = package(patched, 0o644);
    let path = pkg.path().join(FILE);
    std::fs::write(blobs.path().join(hash(CODE)), CODE).unwrap();
    let files = one(unreadable_entry(CODE, patched, r#""644""#));

    let verify = verify_file_rollback(pkg.path(), FILE, &files[FILE], blobs.path()).await;
    assert_eq!(verify.status, VerifyRollbackStatus::Ready);
    let rolled = rollback_package_patch(
        ReadScope::Workspace,
        PURL,
        pkg.path(),
        &files,
        blobs.path(),
        false,
    )
    .await;
    assert!(rolled.success, "{:?}", rolled.error);
    assert_eq!(std::fs::read(&path).unwrap(), CODE);
    assert_eq!(mode_of(&path), 0o644);
}

/// A copy judged by its content alone (a vendored artifact) is judged
/// the same whatever `mode` its entry has, readable or not.
#[tokio::test]
async fn a_content_only_check_never_reads_the_mode_or_the_bits() {
    let (pkg, _blobs) = package(CODE, 0o666);
    for info in [
        entry(CODE, CODE, Some("0644")),
        entry(CODE, CODE, None),
        unreadable_entry(CODE, CODE, r#""644""#),
    ] {
        let verify = verify_file_content(pkg.path(), FILE, &info).await;
        assert_eq!(
            verify.status,
            VerifyStatus::AlreadyPatched,
            "{:?}",
            info.mode
        );
        assert!(!verify.permissions_only);
    }
    let before = entry(CODE, b"patched\n", Some("0644"));
    let verify = verify_file_content(pkg.path(), FILE, &before).await;
    assert_eq!(verify.status, VerifyStatus::Ready);
    assert!(!verify.permissions_only);
}

/// Inside a group commit a captured write is given its file's mode when
/// the commit replaces it, and a write that changes no byte is dropped, so
/// the bits cannot be cleared there, and nothing is written for real
/// while one is open. Staging such a change is refused and the file is
/// left as it was; a change with no bit to clear is captured as before.
#[test]
fn a_captured_write_that_must_clear_bits_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let pkg = root_path.join("pkg");
    let path = pkg.join(FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, CODE).unwrap();
    chmod(&path, 0o666);
    let inode = std::fs::metadata(&path).unwrap().ino();

    let commit = crate::utils::group_commit::GroupCommit::begin(&root_path);
    assert!(crate::utils::group_commit::is_capturing(&path));
    let mut write = PackageWrite::new();
    let refused = write
        .stage_write(
            &pkg,
            FILE,
            CODE,
            &hash(CODE),
            FileMode::parse("0644").as_ref(),
        )
        .unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(mode_of(&path), 0o666);
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);

    // No bit to clear (the mode grants them, or there is no mode): the
    // write is captured, and the file on disk is untouched.
    for mode in [FileMode::parse("0666"), None] {
        write
            .stage_write(&pkg, FILE, b"patched\n", &hash(b"patched\n"), mode.as_ref())
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), CODE);
        assert_eq!(mode_of(&path), 0o666);
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    }
    drop(write);
    drop(commit);
}

/// A file that holds neither side of its entry is written under a
/// tolerant policy, and a missing one is skipped under `--force`. Neither
/// happens for a record with a mode this release cannot read: it is
/// refused before any file is verified, so nothing is written and nothing
/// is reported as applied.
#[tokio::test]
async fn no_policy_writes_a_file_of_a_record_with_a_mode_that_cannot_be_read() {
    const OTHER: &str = "lib/b.rb";
    let patched: &[u8] = b"patched\n";
    let edited: &[u8] = b"edited by hand\n";
    for policy in [
        MismatchPolicy::Strict,
        MismatchPolicy::SocketContent,
        MismatchPolicy::Warn,
        MismatchPolicy::Force,
    ] {
        // `lib/a.rb` matches neither hash; `lib/b.rb` is missing.
        let (pkg, blobs) = package(edited, 0o666);
        let path = pkg.path().join(FILE);
        std::fs::write(blobs.path().join(hash(patched)), patched).unwrap();
        let files = HashMap::from([
            (
                FILE.to_string(),
                unreadable_entry(CODE, patched, r#""644""#),
            ),
            (OTHER.to_string(), entry(CODE, patched, Some("0644"))),
        ]);
        let result = apply_package_patch(
            ReadScope::Workspace,
            PURL,
            pkg.path(),
            &files,
            &PatchSources::blobs_only(blobs.path()),
            false,
            policy,
        )
        .await;
        assert!(!result.success, "{policy:?}");
        assert_eq!(
            result.failure_cause(),
            Some(ApplyFailureCause::Coded(UNREADABLE_FILE_MODE)),
            "{policy:?}"
        );
        assert!(result.files_patched.is_empty(), "{policy:?}");
        assert_eq!(result.files_verified.len(), 1, "{policy:?}");
        assert_eq!(result.files_verified[0].file, FILE);
        assert_eq!(
            result.files_verified[0].status,
            VerifyStatus::UnreadableMode
        );
        assert_eq!(std::fs::read(&path).unwrap(), edited, "{policy:?}");
        assert_eq!(mode_of(&path), 0o666, "{policy:?}");
        assert!(!pkg.path().join(OTHER).exists(), "{policy:?}");
    }

    // The same record with a mode this release reads is written under the
    // tolerant policies, as any record is.
    let (pkg, blobs) = package(edited, 0o666);
    std::fs::write(blobs.path().join(hash(patched)), patched).unwrap();
    let files = one(entry(CODE, patched, Some("0644")));
    let result = apply_package_patch(
        ReadScope::Workspace,
        PURL,
        pkg.path(),
        &files,
        &PatchSources::blobs_only(blobs.path()),
        false,
        MismatchPolicy::Warn,
    )
    .await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(std::fs::read(pkg.path().join(FILE)).unwrap(), patched);
    assert_eq!(mode_of(&pkg.path().join(FILE)), 0o644);
}

/// An entry that fixes a file's permissions alone is told from every
/// other entry by its mode and its equal hashes.
#[test]
fn a_permissions_only_entry_has_a_mode_and_unchanged_content() {
    assert!(entry(CODE, CODE, Some("0644")).is_permissions_only());
    assert!(unreadable_entry(CODE, CODE, r#""644""#).is_permissions_only());
    // Unchanged content without a mode is the record shape that existed
    // before modes: it is not one.
    assert!(!entry(CODE, CODE, None).is_permissions_only());
    assert!(!entry(CODE, b"patched\n", Some("0644")).is_permissions_only());
    let added = PatchFileInfo {
        before_hash: String::new(),
        after_hash: String::new(),
        mode: FileMode::parse("0644"),
    };
    assert!(!added.is_permissions_only());
}

/// A copy that is judged and written by its content takes the record
/// without its modes; a record that has none is handed over as it is.
#[test]
fn a_content_only_copy_takes_the_record_without_its_modes() {
    let plain = one(entry(CODE, b"patched\n", None));
    assert!(matches!(
        without_modes(&plain),
        std::borrow::Cow::Borrowed(_)
    ));
    let mut with_modes = one(entry(CODE, CODE, Some("0644")));
    with_modes.insert(
        "lib/b.rb".to_string(),
        unreadable_entry(CODE, b"patched\n", r#""644""#),
    );
    assert!(has_unreadable_mode(&with_modes));
    let stripped = without_modes(&with_modes);
    assert!(!has_unreadable_mode(&stripped));
    assert_eq!(stripped.len(), 2);
    for (name, info) in stripped.iter() {
        assert_eq!(info.mode, None, "{name}");
        assert_eq!(info.before_hash, with_modes[name].before_hash);
        assert_eq!(info.after_hash, with_modes[name].after_hash);
    }
}
