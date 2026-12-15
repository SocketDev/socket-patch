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
async fn changing_the_integrity_target_requires_reverting_with_the_original_setting() {
    let v13 = include_str!("../../../../tests/fixtures/pnpm-hosted/13.0.0-alpha.0/pnpm-lock.yaml")
        .replace(
            "\"settings\": {",
            "\"settings\": {\n\t\t\"integrityTarget\": \"tar\",",
        );
    for template in [tar_lock(), v13] {
        for (from, to) in [("tar", "resource"), ("resource", "tar")] {
            let replace_target = |text: &str, from: &str, to: &str| {
                text.replace(
                    &format!("integrityTarget: {from}"),
                    &format!("integrityTarget: {to}"),
                )
                .replace(
                    &format!("\"integrityTarget\": \"{from}\""),
                    &format!("\"integrityTarget\": \"{to}\""),
                )
            };
            let before = replace_target(&template, "tar", from);
            let fx = fixture_with(P1_BEFORE_PKG, &before).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let mut state = VendorState::new();
            state.entries.insert(entry.base_purl.clone(), entry.clone());
            state::save_state(fx.root(), &state).await.unwrap();

            let wired = fx.read(PNPM_LOCK).await;
            let switched = replace_target(&wired, from, to);
            assert_ne!(switched, wired);
            tokio::fs::write(fx.root().join(PNPM_LOCK), &switched)
                .await
                .unwrap();
            let workspace = fx.read(PNPM_WORKSPACE).await;
            let code = "vendor_lock_entry_unsupported";
            assert_eq!(
                preflight_packages(fx.root(), &[(&entry.base_purl, &fx.record)]).await,
                vec![Err(code)]
            );
            for dry in [true, false] {
                let detail = expect_refused(fx.vendor(dry).await, code);
                let result = revert_pnpm(&entry, fx.root(), dry).await;
                assert!(!result.success);
                for why in [detail, result.error.unwrap()] {
                    assert!(
                        why.contains(&format!("lockfile.integrityTarget to {from}")),
                        "{why}"
                    );
                    assert!(why.contains("pnpm install --no-frozen-lockfile"), "{why}");
                    assert!(why.contains("vendor --revert"), "{why}");
                }
            }
            assert_eq!(fx.read(PNPM_LOCK).await, switched);
            assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
            tokio::fs::write(fx.root().join(PNPM_LOCK), &wired)
                .await
                .unwrap();
            assert!(revert_pnpm(&entry, fx.root(), false).await.success);
            assert_eq!(fx.read(PNPM_LOCK).await, before);
        }
    }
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
        lock.replace(
            "snapshots:\n",
            "snapshots:\n\n  '@a/p@file:local':\n    dependencies:\n      left-pad: 1.2.0\n",
        ),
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

#[tokio::test]
async fn a_commented_snapshot_header_does_not_retire_a_live_override() {
    let fx = fixture_with(P1_BEFORE_PKG, &tar_lock()).await;
    let (result, _, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    let ws = fx.read(PNPM_WORKSPACE).await;
    let header = "    optionalDependencies:";
    let text = fx
        .read(PNPM_LOCK)
        .await
        .replace(header, &format!("{header} # keep"));
    assert!(text.contains("# keep"));
    tokio::fs::write(fx.root().join(PNPM_LOCK), &text)
        .await
        .unwrap();
    let (result, _, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    assert_eq!(fx.read(PNPM_LOCK).await, text);
    assert_eq!(fx.read(PNPM_WORKSPACE).await, ws);
    let inline = text.replace(
        &format!("{header} # keep\n      left-pad: file:{}", fx.rel_tgz()),
        &format!("{header} {{left-pad: file:{}}}", fx.rel_tgz()),
    );
    assert_ne!(inline, text);
    tokio::fs::write(fx.root().join(PNPM_LOCK), &inline)
        .await
        .unwrap();
    expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
    assert_eq!(fx.read(PNPM_LOCK).await, inline);
    assert_eq!(fx.read(PNPM_WORKSPACE).await, ws);
}

#[tokio::test]
async fn parent_selectors_follow_parent_upgrades_without_taking_user_overrides() {
    let v13 = include_str!("../../../../tests/fixtures/pnpm-hosted/13.0.0-alpha.0/pnpm-lock.yaml")
        .replace("\"settings\": {", "\"settings\": {\n\t\t\"integrityTarget\": \"tar\",")
        .replace("\"packages\": {\n", "\"packages\": {\n\t\t\"@a/p@1.0.0\": {\n\t\t\t\"integrity\": \"sha512-P\",\n\t\t\t\"dependencies\": {\n\t\t\t\t\"left-pad\": \"1.3.0\",\n\t\t\t},\n\t\t},\n\n");
    for original in [tar_lock(), v13] {
        for rotate in [false, true] {
            let mut fx = fixture_with(P1_BEFORE_PKG, &original).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{result:?}");
            let entry = entry.unwrap();
            let path = fx.root().join(PNPM_LOCK);
            // pnpm keeps old override declarations as it resolves a new parent.
            let changed = fx
                .read(PNPM_LOCK)
                .await
                .replace("@a/p@1.0.0", "@a/p@1.1.0")
                .replace("@a/p@1.1.0>left-pad", "@a/p@1.0.0>left-pad");
            tokio::fs::write(&path, &changed).await.unwrap();
            let ws = fx.read(PNPM_WORKSPACE).await;
            for (key, val) in [
                ("@a/p@1.0.0>left-pad", "1.2.0".to_owned()),
                ("@a/p@^1>left-pad", format!("file:{}", fx.rel_tgz())),
            ] {
                let user = ws
                    .lines()
                    .map(|line| {
                        if line.contains("@a/p@1.0.0>left-pad") {
                            format!("  '{key}': {val}\n")
                        } else {
                            format!("{line}\n")
                        }
                    })
                    .collect::<String>();
                write_ws(&fx, &user).await;
                expect_refused(fx.vendor(false).await, "vendor_override_conflict");
                assert_eq!(fx.read(PNPM_LOCK).await, changed);
                assert_eq!(fx.read(PNPM_WORKSPACE).await, user);
            }
            write_ws(&fx, &ws).await;
            if rotate {
                fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_owned();
            }
            let (result, current, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{result:?}");
            let mut current = current.unwrap();
            crate::vendor::state::carry_forward_wiring(&entry, &mut current);
            for file in [PNPM_LOCK, PNPM_WORKSPACE] {
                let text = fx.read(file).await;
                assert!(!text.contains("@a/p@1.0.0>left-pad"), "{text}");
                assert!(text.contains("@a/p@1.1.0>left-pad"), "{text}");
                if rotate {
                    assert!(!text.contains(UUID), "{text}");
                }
            }
            let outcome = revert_pnpm(&current, fx.root(), false).await;
            assert!(outcome.success, "{outcome:?}");
            assert_eq!(
                fx.read(PNPM_LOCK).await,
                original.replace("@a/p@1.0.0", "@a/p@1.1.0")
            );
            assert!(!ws_exists(&fx).await);
        }
    }
}
