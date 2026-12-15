use super::*;
use crate::vendor::lock_inventory::{recover_lock_entry, LockIntegrity};
use std::io::Read;

fn tar_lock() -> String {
    P1_BEFORE_LOCK
        .replace("settings:\n", "settings:\n  integrityTarget: tar\n")
        .replace("packages:\n", "packages:\n\n  '@a/p@1.0.0':\n    resolution: {integrity: sha512-P}\n")
        .replace("snapshots:\n", "snapshots:\n\n  '@a/p@1.0.0(peer@1.0.0)':\n    optionalDependencies:\n      left-pad: 1.3.0\n")
}

#[tokio::test]
async fn v9_tar_integrity_covers_the_uncompressed_file_and_survives_recovery() {
    let lock = tar_lock();
    let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
    let workspace = "lockfile:\n  integrityTarget: tar\n";
    write_ws(&fx, workspace).await;
    let (result, entry, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    let entry = entry.unwrap();
    let tgz = tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap();
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(&tgz[..])
        .read_to_end(&mut tar)
        .unwrap();
    let wired = fx.read(PNPM_LOCK).await;
    assert!(wired.contains(&crate::utils::digest::sha512_sri_of(&tar)));
    assert!(!wired.contains(&fx.actual_integrity().await));
    let ws = fx.read(PNPM_WORKSPACE).await;
    for text in [&wired, &ws] {
        assert!(text.contains("@a/p@1.0.0>left-pad"), "{text}");
        assert!(!text.contains("consumer@file:consumer>"), "{text}");
    }
    assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
    let recovered = recover_lock_entry(fx.root(), &entry).await.unwrap();
    assert!(matches!(recovered.integrity, LockIntegrity::TarSri(pin) if lock.contains(&pin)));
    let (again, _, _) = expect_done(fx.vendor(false).await);
    assert!(again.success, "{again:?}");
    assert_eq!(fx.read(PNPM_LOCK).await, wired);
    assert_eq!(fx.read(PNPM_WORKSPACE).await, ws);

    let drift = wired.replace("integrityTarget: tar", "integrityTarget: resource");
    tokio::fs::write(fx.root().join(PNPM_LOCK), &drift)
        .await
        .unwrap();
    for dry_run in [true, false] {
        let outcome = revert_pnpm(&entry, fx.root(), dry_run).await;
        assert!(!outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PNPM_LOCK).await, drift);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws);
    }
    tokio::fs::write(fx.root().join(PNPM_LOCK), &wired)
        .await
        .unwrap();
    let outcome = revert_pnpm(&entry, fx.root(), false).await;
    assert!(outcome.success, "{:?}", outcome.error);
    assert_eq!(fx.read(PNPM_LOCK).await, lock);
    assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
}

#[tokio::test]
async fn v9_tar_parent_selectors_must_be_unambiguous_and_owned() {
    let lock = tar_lock();
    let mixed = lock.replace(
        "snapshots:\n",
        "snapshots:\n\n  '@a/p@1.0.0(peer@2.0.0)':\n    dependencies:\n      left-pad: 1.2.0\n",
    );
    for invalid in [
        mixed,
        lock.replace("integrityTarget: tar", "integrityTarget: future"),
    ] {
        let fx = fixture_with(P1_BEFORE_PKG, &invalid).await;
        expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert_eq!(fx.read(PNPM_LOCK).await, invalid);
        assert!(!ws_exists(&fx).await);
    }
    let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
    let workspace = "overrides:\n  '@a/p@1.0.0>left-pad': 1.2.0\n";
    write_ws(&fx, workspace).await;
    expect_refused(fx.vendor(false).await, "vendor_override_conflict");
    assert_eq!(fx.read(PNPM_LOCK).await, lock);
    assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
}
