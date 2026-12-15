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
    crate::utils::fs::remove_link(&p.link).await.unwrap();
    symlink_dir(p.lock.parent().unwrap(), &p.link).unwrap();
    assert!(Stage::prepare(KEY, &p.link, false).await.is_err());
    assert_eq!(
        shared_store_of(ReadScope::Workspace, &p.link)
            .await
            .unwrap()
            .kind,
        SharedStoreKind::OutsideInstallTree
    );
}

#[tokio::test]
async fn pnpm_cargo_relink_preserves_local_edits_and_restores_only_a_pristine_copy() {
    let p = Project::new();
    let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
    let private = stage.source.clone();
    stage.publish().await.unwrap();
    assert!(is_private(&p.link));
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
