use super::*;
use crate::patch::shared_store::{shared_store_of, SharedStoreKind};
use crate::utils::repo_root::ReadScope;

const KEY: &str = "pkg:cargo/example@1.0.1";

struct Project {
    _tmp: TempDir,
    slot: PathBuf,
    link: PathBuf,
    lock: PathBuf,
}

impl Project {
    fn new() -> Self {
        Self::named("example")
    }

    fn named(name: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let app = root.join("project");
        let checksum = "a".repeat(64);
        let slot = root
            .join("store/v11/crates")
            .join(name)
            .join("1.0.1")
            .join(&checksum);
        let link = app.join(format!(".pnpm/crates/crates-io/{name}-1.0.1"));
        let lock = app.join("Cargo.lock");
        fs::create_dir_all(slot.join("src")).unwrap();
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        fs::write(&lock,format!("version=4\n[[package]]\nname='{name}'\nversion='1.0.1'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{checksum}'\n")).unwrap();
        fs::write(slot.join("src/lib.rs"), "original").unwrap();
        fs::write(
            slot.join(CHECKSUM),
            serde_json::json!({"package":checksum,"files":{}}).to_string(),
        )
        .unwrap();
        symlink_dir(&slot, &link).unwrap();
        Self {
            _tmp: tmp,
            slot,
            link,
            lock,
        }
    }
}

#[tokio::test]
async fn normalized_purl_uses_the_published_spelling_for_both_crate_paths() {
    let p = Project::named("lazy_static");
    let key = "pkg:cargo/lazy-static@1.0.1";
    let lock = fs::read_to_string(&p.lock).unwrap();
    fs::write(&p.lock, lock.replace("lazy_static", "lazy-static")).unwrap();
    assert!(Stage::prepare(key, &p.link, true).await.is_err());
    fs::write(&p.lock, lock).unwrap();
    assert!(Stage::prepare(key, &p.link, true).await.unwrap().is_none());
    let stage = Stage::prepare(key, &p.link, false).await.unwrap().unwrap();
    fs::write(stage.source.join("src/lib.rs"), "patched").unwrap();
    stage.publish().await.unwrap();
    assert_eq!(
        fs::read_to_string(p.link.join("src/lib.rs")).unwrap(),
        "patched"
    );
    assert_eq!(
        fs::read_to_string(p.slot.join("src/lib.rs")).unwrap(),
        "original"
    );
    fs::write(p.link.join("src/lib.rs"), "original").unwrap();
    relink_if_pristine(key, &p.link).await;
    assert_eq!(p.link.canonicalize().unwrap(), p.slot);
}

#[tokio::test]
async fn pnpm_cargo_preview_drop_and_concurrent_install_leave_the_original_alone() {
    let p = Project::new();
    for path in [&p.slot, &p.link, &p.slot.join("src")] {
        assert_eq!(
            shared_store_of(ReadScope::Workspace, path)
                .await
                .unwrap()
                .kind,
            SharedStoreKind::PnpmCrate
        );
    }
    let count = || {
        fs::read_dir(p.link.ancestors().nth(2).unwrap())
            .unwrap()
            .count()
    };
    assert!(Stage::prepare(KEY, &p.link, true).await.unwrap().is_none());
    assert_eq!(count(), 1);
    let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
    fs::write(stage.source.join("src/lib.rs"), "patched").unwrap();
    drop(stage);
    assert_eq!(count(), 1);
    let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
    crate::utils::fs::remove_link(&p.link).await.unwrap();
    symlink_dir(&p.slot.join("src"), &p.link).unwrap();
    assert!(stage.publish().await.is_err());
    assert_eq!(p.link.canonicalize().unwrap(), p.slot.join("src"));
    assert_eq!(
        fs::read_to_string(p.slot.join("src/lib.rs")).unwrap(),
        "original"
    );
    assert_eq!(count(), 1);
}

#[tokio::test]
async fn pnpm_cargo_rollback_can_precede_the_vendored_lock_revert() {
    let p = Project::new();
    let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
    let private = stage.source.clone();
    stage.publish().await.unwrap();
    let registry = fs::read_to_string(&p.lock).unwrap();
    fs::write(
        &p.lock,
        "version=4\n[[package]]\nname='example'\nversion='1.0.1'\n",
    )
    .unwrap();
    assert!(Stage::prepare(KEY, &p.link, false).await.is_err());
    assert!(Stage::for_rollback("pkg:cargo/other@1.0.1", &p.link)
        .await
        .is_err());
    let pinned = Stage::for_rollback(KEY, &p.link).await.unwrap();
    assert_eq!(pinned.source, private);
    pinned.publish().await.unwrap();
    relink_if_pristine(KEY, &p.link).await;
    assert!(is_private(&p.link));
    fs::write(&p.lock, registry).unwrap();
    relink_if_pristine(KEY, &p.link).await;
    assert_eq!(p.link.canonicalize().unwrap(), p.slot);
}

#[tokio::test]
async fn pnpm_cargo_legacy_store_rollback_explains_recovery_and_preserves_the_slot() {
    use crate::hash::git_sha256::compute_git_sha256_from_bytes as hash;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::rollback::rollback_package_patch;

    let p = Project::new();
    let file = p.slot.join("src/lib.rs");
    let blobs = p.lock.parent().unwrap().join("blobs");
    fs::create_dir(&blobs).unwrap();
    fs::write(blobs.join(hash(b"original")), "original").unwrap();
    fs::write(&file, "patched").unwrap();
    let files = std::collections::HashMap::from([(
        "src/lib.rs".to_string(),
        PatchFileInfo {
            before_hash: hash(b"original"),
            after_hash: hash(b"patched"),
            mode: None,
        },
    )]);
    let checksum = fs::read(p.slot.join(CHECKSUM)).unwrap();
    for dry in [true, false] {
        let result =
            rollback_package_patch(ReadScope::Workspace, KEY, &p.link, &files, &blobs, dry).await;
        assert!(!result.success);
        let message = result.error.unwrap();
        assert!(
            message.contains("pnpm install --frozen-lockfile"),
            "{message}"
        );
        assert!(message.contains("backup"), "{message}");
        assert_eq!(fs::read(&file).unwrap(), b"patched");
        assert_eq!(fs::read(p.slot.join(CHECKSUM)).unwrap(), checksum);
    }
    // pnpm has fetched the original crate again. Even now, the engine
    // must leave the shared checksum file alone.
    fs::write(&file, "original").unwrap();
    let result =
        rollback_package_patch(ReadScope::Workspace, KEY, &p.link, &files, &blobs, false).await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(fs::read(p.slot.join(CHECKSUM)).unwrap(), checksum);
}

#[tokio::test]
async fn pnpm_cargo_reapply_and_rollback_stay_on_the_private_copy_during_install() {
    for rollback in [false, true] {
        let p = Project::new();
        let pristine = Stage::for_rollback(KEY, &p.link).await.unwrap();
        assert_eq!(pristine.source, p.slot);
        let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
        let private = stage.source.clone();
        fs::write(private.join("src/lib.rs"), "first patch").unwrap();
        stage.publish().await.unwrap();
        let pinned = if rollback {
            Stage::for_rollback(KEY, &p.link).await.unwrap()
        } else {
            Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap()
        };
        assert_eq!(pinned.source, private);
        // pnpm relinks after verification and before the patch engine writes.
        crate::utils::fs::remove_link(&p.link).await.unwrap();
        symlink_dir(&p.slot, &p.link).unwrap();
        fs::write(pinned.source.join("src/lib.rs"), "changed").unwrap();
        fs::write(pinned.source.join(CHECKSUM), "{}").unwrap();
        assert!(pinned.publish().await.is_err());
        assert_eq!(p.link.canonicalize().unwrap(), p.slot);
        assert_eq!(
            fs::read_to_string(p.slot.join("src/lib.rs")).unwrap(),
            "original"
        );
        assert_ne!(fs::read_to_string(p.slot.join(CHECKSUM)).unwrap(), "{}");
    }
}

#[tokio::test]
async fn pnpm_cargo_will_not_patch_a_foreign_link_checksum_or_source() {
    let p = Project::new();
    let lock = fs::read_to_string(&p.lock).unwrap();
    for invalid in [
        lock.replace("github.com", "example.org"),
        lock.replace(&"a".repeat(64), &"b".repeat(64)),
        String::new(),
    ] {
        fs::write(&p.lock, invalid).unwrap();
        assert!(Stage::prepare(KEY, &p.link, true).await.is_err());
    }
    fs::write(&p.lock, lock).unwrap();
    symlink_dir(&p.slot, &p.slot.join("nested")).unwrap();
    assert!(Stage::prepare(KEY, &p.link, false).await.is_err());
    crate::utils::fs::remove_link(&p.slot.join("nested"))
        .await
        .unwrap();
    fs::write(p.slot.join(CHECKSUM), "{}").unwrap();
    assert!(Stage::prepare(KEY, &p.link, true).await.is_err());
    assert!(verified_recorded_link(KEY, &p.link).await.is_err());
    crate::utils::fs::remove_link(&p.link).await.unwrap();
    symlink_dir(p.lock.parent().unwrap(), &p.link).unwrap();
    assert!(Stage::prepare(KEY, &p.link, false).await.is_err());
    assert!(verified_recorded_link(KEY, &p.link).await.is_err());
    assert_eq!(
        shared_store_of(ReadScope::Workspace, &p.link)
            .await
            .unwrap()
            .kind,
        SharedStoreKind::OutsideInstallTree
    );
}

#[test]
fn a_directory_replaced_by_a_file_or_link_is_not_pristine() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let item = a.path().join("item");
    fs::create_dir(&item).unwrap();
    fs::create_dir(b.path().join("item")).unwrap();
    assert!(same_tree(a.path(), b.path()).unwrap());

    fs::remove_dir(&item).unwrap();
    fs::write(&item, []).unwrap();
    assert!(!same_tree(a.path(), b.path()).unwrap());
    assert!(!same_tree(b.path(), a.path()).unwrap());

    fs::remove_file(&item).unwrap();
    symlink_dir(b.path().join("item"), &item).unwrap();
    assert!(!same_tree(a.path(), b.path()).unwrap());
    assert!(!same_tree(b.path(), a.path()).unwrap());
}

#[tokio::test]
async fn pnpm_cargo_relink_preserves_local_edits_and_restores_only_a_pristine_copy() {
    let p = Project::new();
    assert!(verified_recorded_link(KEY, &p.link).await.unwrap());
    let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
    let private = stage.source.clone();
    stage.publish().await.unwrap();
    assert!(is_private(&p.link));
    assert!(verified_recorded_link(KEY, &p.link).await.unwrap());
    assert!(shared_store_of(ReadScope::Workspace, &p.link)
        .await
        .is_none());
    fs::write(private.join("extra"), "mine").unwrap();
    relink_if_pristine(KEY, &p.link).await;
    assert_eq!(fs::read_to_string(p.link.join("extra")).unwrap(), "mine");
    assert!(!p.slot.join("extra").exists());
    fs::remove_file(private.join("extra")).unwrap();
    relink_if_pristine(KEY, &p.link).await;
    assert_eq!(p.link.canonicalize().unwrap(), p.slot);
    assert!(!private.exists());
}

#[cfg(windows)]
#[test]
fn junction_swap_recovers_the_original_after_failure_or_a_concurrent_install() {
    let p = Project::new();
    let old = fs::read_link(&p.link).unwrap();
    let next = p.link.with_file_name("new");
    assert!(swap_junction(&next, &p.link, &old).is_err());
    assert_eq!(p.link.canonicalize().unwrap(), p.slot);
    symlink_dir(p.slot.join("src"), &next).unwrap();
    assert!(swap_junction(&next, &p.link, &p.slot.join("src")).is_err());
    assert_eq!(p.link.canonicalize().unwrap(), p.slot);
    swap_junction(&next, &p.link, &old).unwrap();
    assert_eq!(p.link.canonicalize().unwrap(), p.slot.join("src"));
    assert_eq!(
        fs::read_to_string(p.slot.join("src/lib.rs")).unwrap(),
        "original"
    );
}
