use super::*;

const CAPTURED: &str =
    include_str!("../../../../tests/fixtures/pnpm-hosted/13.0.0-alpha.0/pnpm-lock.yaml");
const BOOT: &str = "---\nlockfileVersion: '9.0'\n\nimporters:\n  .:\n    configDependencies: {}\n\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-BOOT}\n---\n";

#[tokio::test]
async fn separate_member_locks_refuse_the_root_override_even_for_an_unrelated_member() {
    let workspace = "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n";
    for before in [CAPTURED, P1_BEFORE_LOCK] {
        let fx = fixture_with(P1_BEFORE_PKG, before).await;
        write_ws(&fx, workspace).await;
        let member = fx.root().join("packages/a");
        tokio::fs::create_dir_all(&member).await.unwrap();
        tokio::fs::write(member.join(PACKAGE_JSON), r#"{"name":"a"}"#)
            .await
            .unwrap();
        let other = before.replace("left-pad", "unrelated");
        tokio::fs::write(member.join(PNPM_LOCK), &other)
            .await
            .unwrap();
        let code = "vendor_pnpm_member_locks";
        assert_eq!(
            preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await,
            vec![Err(code)]
        );
        for dry in [true, false] {
            let detail = expect_refused(fx.vendor(dry).await, code);
            assert!(detail.contains("packages/a/pnpm-lock.yaml"), "{detail}");
        }
        assert_eq!(fx.read(PNPM_LOCK).await, before);
        assert_eq!(fx.read("packages/a/pnpm-lock.yaml").await, other);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert!(!fx.root().join(".socket/vendor").exists());

        // Without an enumerable list we cannot establish which locks need edits.
        write_ws(&fx, "sharedWorkspaceLockfile: false\n").await;
        expect_refused(fx.vendor(false).await, code);
    }
}

#[tokio::test]
async fn v13_vendoring_rotates_the_file_id_and_preserves_the_boot_document_and_build_choices() {
    let orig = format!("{BOOT}{CAPTURED}").replace('\n', "\r\n");
    let pkg = r#"{"dependencies":{"left-pad":"1.3.0"},"pnpm":{"allowBuilds":{"left-pad":false},"overrides":{"left-pad":"1.2.0"}}}"#;
    let workspace = "packages:\n  - '.'\nallowBuilds:\n  left-pad: true\n";
    let mut fx = fixture_with(pkg, &orig).await;
    write_ws(&fx, workspace).await;
    let (dry, _, _) = expect_done(fx.vendor(true).await);
    assert!(dry.success, "{dry:?}");
    assert_eq!(fx.read(PNPM_LOCK).await, orig);
    let (result, first, warnings) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    let first = first.unwrap();
    assert!(warnings
        .iter()
        .any(|w| w.code == VENDOR_CONFIG_DEPENDENCY_UNPATCHED));
    assert_eq!(pnpm_entry_in_use(&first, fx.root()).await, Some(true));
    assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
    assert!(fx
        .read(PNPM_WORKSPACE)
        .await
        .contains(&format!("left-pad@file:{}: true", fx.rel_tgz())));
    let wired = fx.read(PNPM_LOCK).await;
    assert!(wired.starts_with(&BOOT.replace('\n', "\r\n")));
    assert!(!wired.replace("\r\n", "").contains('\n'));
    assert!(wired.contains(&fx.actual_integrity().await));
    let (result, _, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    assert_eq!(fx.read(PNPM_LOCK).await, wired);

    fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
    let (result, next, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    let mut next = next.unwrap();
    assert!(!fx.read(PNPM_LOCK).await.contains(UUID));
    assert_eq!(pnpm_entry_in_use(&first, fx.root()).await, Some(false));
    assert_eq!(pnpm_entry_in_use(&next, fx.root()).await, Some(true));
    crate::vendor::state::carry_forward_wiring(&first, &mut next);
    let outcome = revert_pnpm(&next, fx.root(), false).await;
    assert!(outcome.success, "{:?}", outcome.error);
    assert_eq!(fx.read(PNPM_LOCK).await, orig);
    assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
    assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
}

#[tokio::test]
async fn v13_rotation_retires_only_the_previous_v9_manifest_edits() {
    use crate::vendor::state::{carry_forward_wiring, save_state, VendorState};
    let before = include_str!("../../../../tests/fixtures/pnpm-hosted/9.15.9/pnpm-lock.yaml");
    let next_id = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
    for pkg in [
        r#"{"dependencies":{"left-pad":"1.3.0"}}"#,
        r#"{"packageManager":"pnpm@12.22.0","dependencies":{"left-pad":"1.3.0"},"pnpm":{"overrides":{"left-pad@1.3.0":"1.3.0","other":"2.0.0"},"allowBuilds":{"left-pad":true}}}"#,
    ] {
        let takeover = pkg.contains("overrides");
        let yaml = if takeover {
            before.replace(
                "importers:",
                "overrides:\n  left-pad@1.3.0: '1.3.0'  # pinned\n\nimporters:",
            )
        } else {
            before.to_owned()
        };
        let mut fx = fixture_with(pkg, &yaml).await;
        let (_, first, _) = expect_done(fx.vendor(false).await);
        let first = first.unwrap();
        let mut state = VendorState::new();
        state.entries.insert(first.base_purl.clone(), first.clone());
        save_state(fx.root(), &state).await.unwrap();
        let manifest_before = fx.read(PACKAGE_JSON).await;
        assert!(manifest_before.contains(UUID));
        let v13 = fixture_with(pkg, CAPTURED).await;
        expect_done(v13.vendor(false).await);
        let migrated = v13
            .read(PNPM_LOCK)
            .await
            .replace(&v13.actual_integrity().await, &fx.actual_integrity().await);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &migrated)
            .await
            .unwrap();
        fx.record.uuid = next_id.into();
        let (dry, _, _) = expect_done(fx.vendor(true).await);
        assert!(dry.success);
        assert_eq!(fx.read(PACKAGE_JSON).await, manifest_before);
        let (result, next, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{result:?}");
        let mut next = next.unwrap();
        assert!(fx.read(PNPM_LOCK).await.contains(next_id));
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
        carry_forward_wiring(&first, &mut next);
        let outcome = revert_pnpm(&next, fx.root(), false).await;
        assert!(outcome.success, "{outcome:?}");
        let restored = fx.read(PNPM_LOCK).await;
        if takeover {
            let graph = Graph::parse(&restored).unwrap();
            assert_eq!(
                graph.overrides().collect::<Vec<_>>(),
                [("left-pad@1.3.0", "1.3.0")]
            );
        } else {
            assert_eq!(restored, CAPTURED);
        }
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
    }
}

#[tokio::test]
async fn v13_reverts_a_lock_migrated_after_v9_vendoring() {
    let before = include_str!("../../../../tests/fixtures/pnpm-hosted/9.15.9/pnpm-lock.yaml");
    for (tar, wildcard) in [(false, false), (true, false), (false, true), (true, true)] {
        let pkg = if wildcard {
            r#"{"dependencies":{"left-pad":"*"}}"#
        } else {
            r#"{"dependencies":{"left-pad":"1.3.0"}}"#
        };
        let (mut yaml, mut json) = if tar {
            (
                before.replace("settings:\n", "settings:\n  integrityTarget: tar\n"),
                CAPTURED.replace(
                    "\"settings\": {",
                    "\"settings\": {\n\t\t\"integrityTarget\": \"tar\",",
                ),
            )
        } else {
            (before.to_owned(), CAPTURED.to_owned())
        };
        if wildcard {
            yaml = yaml.replace("specifier: 1.3.0", "specifier: '*'");
            json = json.replace("\"left-pad\": \"1.3.0\",", "\"left-pad\": {\n\t\t\t\t\t\"specifier\": \"*\",\n\t\t\t\t\t\"version\": \"1.3.0\",\n\t\t\t\t},");
        }
        let fx = fixture_with(pkg, &yaml).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{result:?}");
        let entry = entry.unwrap();

        // An install migrates the lock while the ledger keeps the original
        // YAML fragments (wrapped with the target when hashing tar data).
        let v13 = fixture_with(pkg, &json).await;
        let (result, native, _) = expect_done(v13.vendor(false).await);
        assert!(result.success, "{result:?}");
        let native = native.unwrap();
        let mut hashes = Vec::new();
        for fixture in [&fx, &v13] {
            hashes.push(if tar {
                let tgz = tokio::fs::read(fixture.root().join(fixture.rel_tgz()))
                    .await
                    .unwrap();
                crate::utils::digest::tar_sha512_sri(&tgz).unwrap()
            } else {
                fixture.actual_integrity().await
            });
        }
        let migrated = v13.read(PNPM_LOCK).await.replace(&hashes[1], &hashes[0]);
        let downgraded = fx.read(PNPM_LOCK).await.replace(&hashes[0], &hashes[1]);
        tokio::fs::write(fx.root().join(PNPM_LOCK), migrated)
            .await
            .unwrap();
        assert_eq!(pnpm_entry_in_use(&entry, fx.root()).await, Some(true));
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PNPM_LOCK).await, json);
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
        assert!(!ws_exists(&fx).await);

        // The opposite direction lacks the v9 snapshot record. Refuse
        // before dropping the workspace override or deleting its artifact.
        let workspace = v13.read(PNPM_WORKSPACE).await;
        tokio::fs::write(v13.root().join(PNPM_LOCK), &downgraded)
            .await
            .unwrap();
        for dry in [true, false] {
            let outcome = revert_pnpm(&native, v13.root(), dry).await;
            assert!(!outcome.success);
            assert!(outcome.error.unwrap().contains("lockfile.format"));
            assert_eq!(v13.read(PNPM_LOCK).await, downgraded);
            assert_eq!(v13.read(PNPM_WORKSPACE).await, workspace);
            assert_eq!(v13.read(PACKAGE_JSON).await, pkg);
            assert!(v13.root().join(v13.rel_tgz()).is_file());
        }
    }
}

#[tokio::test]
async fn v13_tar_integrity_covers_the_uncompressed_artifact_and_drift_blocks_rollback() {
    use std::io::Read;
    let lock = CAPTURED.replace(
        "\"settings\": {",
        "\"settings\": {\n\t\t\"integrityTarget\": \"tar\",",
    );
    let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
    let (result, entry, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    let entry = entry.unwrap();
    let tgz = tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap();
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(&tgz[..])
        .read_to_end(&mut tar)
        .unwrap();
    let expected = crate::utils::digest::sha512_sri_of(&tar);
    let wired = fx.read(PNPM_LOCK).await;
    assert!(!wired.contains(&fx.actual_integrity().await));
    assert!(wired.contains(&expected), "{wired}");
    let workspace = fx.read(PNPM_WORKSPACE).await;
    for drift in [
        wired.replace(&expected, "sha512-WRONG"),
        wired.replace("\"tar\"", "\"resource\""),
    ] {
        tokio::fs::write(fx.root().join(PNPM_LOCK), &drift)
            .await
            .unwrap();
        for dry_run in [true, false] {
            let outcome = revert_pnpm(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "{:?}", outcome.error);
            assert_eq!(fx.read(PNPM_LOCK).await, drift);
            assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
            assert!(fx.root().join(fx.rel_tgz()).is_file());
        }
    }
    tokio::fs::write(fx.root().join(PNPM_LOCK), wired)
        .await
        .unwrap();
    let outcome = revert_pnpm(&entry, fx.root(), false).await;
    assert!(outcome.success, "{:?}", outcome.error);
    assert_eq!(fx.read(PNPM_LOCK).await, lock);
    assert!(!ws_exists(&fx).await);
}

#[tokio::test]
async fn v13_tar_overrides_are_scoped_to_the_exact_parent_and_revert_together() {
    let parent = |key: &str, field: &str, version: &str| {
        format!(
        "\n\t\t\"{key}\": {{\n\t\t\t\"integrity\": \"sha512-P\",\n\t\t\t\"{field}\": {{\n\t\t\t\t\"left-pad\": \"{version}\",\n\t\t\t}},\n\t\t}},\n"
    )
    };
    let lock = CAPTURED
        .replace(
            "\"settings\": {",
            "\"settings\": {\n\t\t\"integrityTarget\": \"tar\",",
        )
        .replace(
            "\"packages\": {\n",
            &format!(
                "\"packages\": {{{}{}{}\n",
                parent("@a/p@1.0.0", "optionalDependencies", "1.3.0"),
                parent("b@1.0.0", "dependencies", "1.3.0"),
                parent("b@2.0.0", "dependencies", "1.2.0")
            ),
        );
    let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
    let (result, entry, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    let entry = entry.unwrap();
    let workspace = fx.read(PNPM_WORKSPACE).await;
    let wired = fx.read(PNPM_LOCK).await;
    for surface in [&workspace, &wired] {
        assert!(surface.contains("@a/p@1.0.0>left-pad"), "{surface}");
        assert!(surface.contains("b@1.0.0>left-pad"), "{surface}");
        assert!(!surface.contains("b@2.0.0>left-pad"), "{surface}");
    }
    let (result, _, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
    assert_eq!(fx.read(PNPM_LOCK).await, wired);
    let outcome = revert_pnpm(&entry, fx.root(), false).await;
    assert!(outcome.success, "{:?}", outcome.error);
    assert_eq!(fx.read(PNPM_LOCK).await, lock);
    assert!(!ws_exists(&fx).await);
}

#[tokio::test]
async fn v13_tar_does_not_cover_a_sibling_or_replace_a_user_parent_override() {
    let lock = CAPTURED
        .replace(
            r#""settings": {"#,
            r#""settings": {"integrityTarget":"tar","#,
        )
        .replace(
            r#""packages": {"#,
            r#""packages": {
            "parent@1.0.0":{"integrity":"sha512-X","snapshots":[
                {"dependencies":{"left-pad":"1.3.0"}},
                {"dependencies":{"left-pad":"1.2.0"}}
            ]},"#,
        );
    let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
    expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
    assert_eq!(fx.read(PNPM_LOCK).await, lock);
    assert!(!ws_exists(&fx).await);

    let lock = lock.replace("1.2.0", "1.3.0");
    for extra in [
        r#""parent@file:other":{"version":"1.0.0","dependencies":{"left-pad":"1.2.0"}},"#,
        r#""parent@file:other":{"resolution":{"type":"directory","directory":"other"},"dependencies":{"left-pad":"1.2.0"}},"#,
        r#""bad@selector@1.0.0":{"dependencies":{"left-pad":"1.3.0"}},"#,
    ] {
        let ambiguous = lock.replace(r#""packages": {"#, &format!("\"packages\": {{{extra}"));
        let fx = fixture_with(P1_BEFORE_PKG, &ambiguous).await;
        expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert_eq!(fx.read(PNPM_LOCK).await, ambiguous);
        assert!(!ws_exists(&fx).await);
    }
    let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
    let workspace = "overrides:\n  'parent@1.0.0>left-pad': 1.2.0\n";
    write_ws(&fx, workspace).await;
    expect_refused(fx.vendor(false).await, "vendor_override_conflict");
    assert_eq!(fx.read(PNPM_LOCK).await, lock);
    assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
    assert!(!fx.root().join(fx.rel_tgz()).exists());
}

#[tokio::test]
async fn v13_directory_declarations_follow_the_checkout_and_revert_to_their_range() {
    let lock = include_str!("../../../../tests/fixtures/pnpm-registry-overrides/v13-directory-dependency/project/pnpm-lock.yaml")
        .replace("leaf", "left-pad").replace("1.0.0", "1.3.0");
    let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
    let (result, entry, warnings) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    let entry = entry.unwrap();
    assert!(warnings
        .iter()
        .any(|w| w.code == "vendor_pnpm_directory_absolute_specifier"));
    let wired = fx.read(PNPM_LOCK).await;
    let root = fx.root().canonicalize().unwrap();
    let absolute =
        crate::vendor::pnpm_lock_legacy::normalize_canonical_root(root.to_str().unwrap());
    let spec = format!("file:{absolute}/{}", fx.rel_tgz());
    assert!(wired.contains(&spec), "{wired}");
    assert!(wired.contains(&format!("\"version\": \"file:{}\"", fx.rel_tgz())));
    let moved = wired.replace(&spec, &format!("file:/previous/{}", fx.rel_tgz()));
    tokio::fs::write(fx.root().join(PNPM_LOCK), moved)
        .await
        .unwrap();
    let (result, next, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    assert_eq!(fx.read(PNPM_LOCK).await, wired);
    let mut next = next.unwrap();
    crate::vendor::state::carry_forward_wiring(&entry, &mut next);
    let outcome = revert_pnpm(&next, fx.root(), false).await;
    assert!(outcome.success, "{:?}", outcome.error);
    assert_eq!(fx.read(PNPM_LOCK).await, lock);
}

#[tokio::test]
async fn v13_catalog_snapshots_match_pnpm_and_restore_independently_of_other_entries() {
    // pnpm 13.0.0-alpha.0, before and after overriding left-pad@1.3.0.
    // The default catalog specifies a range and the named one an exact version.
    let before =
        include_str!("../../../../tests/fixtures/vendor/npm/pnpm/v13-catalogs/before.yaml");
    let after = include_str!("../../../../tests/fixtures/vendor/npm/pnpm/v13-catalogs/after.yaml");
    let pkg =
        r#"{"name":"app","dependencies":{"left-pad":"catalog:","is-number":"catalog:other"}}"#;
    let workspace = "packages:\n  - 'packages/*'\ncatalog:\n  left-pad: ^1.1.0\ncatalogs:\n  other:\n    left-pad: 1.3.0\n    is-number: 7.0.0\n";
    let fx = fixture_with(pkg, before).await;
    write_ws(&fx, workspace).await;
    let (result, entry, _) = expect_done(fx.vendor(false).await);
    assert!(result.success, "{result:?}");
    let entry = entry.unwrap();
    let expected = after.replace("ARTIFACT_INTEGRITY", &fx.actual_integrity().await);
    assert_eq!(fx.read(PNPM_LOCK).await, expected);
    assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
    assert!(fx.read(PNPM_WORKSPACE).await.contains(workspace));
    let drift = expected.replace(
        r#""is-number": "7.0.0","#,
        r#""is-number": "7.0.0", "left-pad": "1.2.0","#,
    );
    tokio::fs::write(fx.root().join(PNPM_LOCK), &drift)
        .await
        .unwrap();
    let blocked = revert_pnpm(&entry, fx.root(), false).await;
    assert!(!blocked.success);
    assert_eq!(fx.read(PNPM_LOCK).await, drift);
    assert!(fx.root().join(fx.rel_tgz()).is_file());
    tokio::fs::write(fx.root().join(PNPM_LOCK), expected)
        .await
        .unwrap();
    let outcome = revert_pnpm(&entry, fx.root(), false).await;
    assert!(outcome.success, "{:?}", outcome.error);
    assert_eq!(fx.read(PNPM_LOCK).await, before);
    assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
}

#[tokio::test]
async fn v13_revert_recovers_catalogs_for_members_added_after_vendoring() {
    let before =
        include_str!("../../../../tests/fixtures/vendor/npm/pnpm/v13-catalogs/before.yaml");
    let pkg =
        r#"{"name":"app","dependencies":{"left-pad":"catalog:","is-number":"catalog:other"}}"#;
    let workspace = "packages:\n  - 'packages/*'\ncatalog:\n  left-pad: ^1.1.0\ncatalogs:\n  other:\n    left-pad: 1.3.0\n    is-number: 7.0.0\n  fresh:\n    left-pad: ^1.2.0\n  incompatible:\n    left-pad: ^2.0.0\n";
    for spec in [
        "catalog:other",
        "catalog:fresh",
        "catalog:missing",
        "catalog:incompatible",
        "file:elsewhere",
    ] {
        let fx = fixture_with(pkg, before).await;
        write_ws(&fx, workspace).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{result:?}");
        let entry = entry.unwrap();
        // A replacement member at the same depth gets the same file:
        // override, but has no recorded importer or catalog selection.
        let member = fx.root().join("packages/b");
        tokio::fs::create_dir_all(&member).await.unwrap();
        let manifest = serde_json::json!({"name":"b","dependencies":{"left-pad":spec}}).to_string();
        tokio::fs::write(member.join(PACKAGE_JSON), &manifest)
            .await
            .unwrap();
        let wired = fx.read(PNPM_LOCK).await.replace("packages/a", "packages/b");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &wired)
            .await
            .unwrap();
        let settings = fx.read(PNPM_WORKSPACE).await;
        let supported = matches!(spec, "catalog:other" | "catalog:fresh");
        for dry in [true, false] {
            let result = revert_pnpm(&entry, fx.root(), dry).await;
            assert_eq!(result.success, supported, "{spec}: {:?}", result.error);
            if dry || !supported {
                assert_eq!(fx.read(PNPM_LOCK).await, wired);
                assert_eq!(fx.read(PNPM_WORKSPACE).await, settings);
                assert!(fx.root().join(fx.rel_tgz()).is_file());
            }
        }
        assert_eq!(fx.read("packages/b/package.json").await, manifest);
        if supported {
            let restored = fx.read(PNPM_LOCK).await;
            assert_eq!(fx.read(PNPM_WORKSPACE).await, workspace);
            if spec == "catalog:other" {
                assert_eq!(restored, before.replace("packages/a", "packages/b"));
            } else {
                assert!(
                    restored.contains(r#""left-pad": "catalog:fresh""#),
                    "{restored}"
                );
                assert!(restored.contains(r#""specifier": "^1.2.0""#), "{restored}");
                assert!(!restored.contains("file:"), "{restored}");
            }
        }
    }
}

#[tokio::test]
async fn v13_unrepresentable_overrides_leave_every_surface_untouched() {
    for lock in [
        CAPTURED.replace(r#""left-pad": "1.3.0""#, r#""alias": "npm:left-pad@1.3.0""#),
        CAPTURED.replace(
            "\"settings\": {",
            r#""settings": {"catalogs":{"default":{"left-pad":"1.3.0"}},"#,
        ),
        CAPTURED.replace("\"integrity\":", r#""revision": "1", "integrity":"#),
        CAPTURED.replace(
            "\"integrity\":",
            r#""resolution": {"directory":"local"}, "integrity":"#,
        ),
    ] {
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert_eq!(fx.read(PNPM_LOCK).await, lock);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert!(!ws_exists(&fx).await);
        assert!(!fx.root().join(fx.rel_tgz()).exists());
    }
}
