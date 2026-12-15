use super::*;

async fn write(root: &Path, name: &str, content: &str) {
    tokio::fs::write(root.join(name), content).await.unwrap();
}

fn entry<'a>(entries: &'a [LockfileEntry], name: &str) -> &'a LockfileEntry {
    entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("no entry for {name}: {entries:?}"))
}

#[tokio::test]
async fn selected_inventory_uses_the_same_locks_as_the_full_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root, "package-lock.json", PACKAGE_LOCK).await;
    write(
        root,
        "Gemfile.lock",
        &rack_lock("https://rubygems.org/", "2.2.8"),
    )
    .await;
    write(root, "requirements.txt", "httpx==0.28.1\n").await;
    write(root, "Cargo.lock", "version = 3\n[[package]]\nname = \"bytes\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n").await;

    let all = inventory_project(root).await;
    for selected in [
        HashSet::new(),
        HashSet::from([Ecosystem::Npm, Ecosystem::Gem]),
        HashSet::from([Ecosystem::Cargo, Ecosystem::Pypi]),
    ] {
        let expected: Vec<_> = all
            .iter()
            .filter(|entry| selected.contains(&Ecosystem::from_purl(&entry.purl).unwrap()))
            .map(|entry| &entry.purl)
            .collect();
        assert!(expected.len() >= selected.len());
        let found = inventory_selected_in(&ProjectView::Disk(root), &selected).await;
        assert_eq!(
            found.iter().map(|entry| &entry.purl).collect::<Vec<_>>(),
            expected
        );
    }
}

// ── package-lock ──────────────────────────────────────────────────────

const PACKAGE_LOCK: &str = r#"{
  "name": "fixture",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "fixture", "version": "1.0.0" },
    "packages/member": { "name": "member", "version": "0.0.1" },
    "node_modules/member": { "resolved": "packages/member", "link": true },
    "node_modules/left-pad": {
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
      "integrity": "sha512-XI5MPz=="
    },
    "node_modules/@scope/pkg": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
      "integrity": "sha512-scoped=="
    },
    "node_modules/left-pad/node_modules/bundled-dep": {
      "version": "1.0.0",
      "inBundle": true
    },
    "node_modules/git-dep": {
      "version": "0.5.0",
      "resolved": "git+ssh://git@github.com/x/git-dep.git#abc"
    },
    "node_modules/local-tarball": {
      "version": "1.0.0",
      "resolved": "file:vendor/local-tarball-1.0.0.tgz",
      "integrity": "sha512-local=="
    },
    "node_modules/vendored": {
      "version": "3.0.0",
      "resolved": "file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/vendored-3.0.0.tgz",
      "integrity": "sha512-ours=="
    },
    "node_modules/evil": {
      "version": "../../escape",
      "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
      "integrity": "sha512-evil=="
    },
    "node_modules/no-version": {
      "resolved": "https://registry.npmjs.org/no-version/-/no-version-1.0.0.tgz"
    }
  }
}
"#;

#[tokio::test]
async fn package_lock_inventories_registry_entries() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "package-lock.json", PACKAGE_LOCK).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::PackageLock);

    let lp = entry(&entries, "left-pad");
    assert_eq!(lp.version, "1.3.0");
    assert_eq!(lp.purl, "pkg:npm/left-pad@1.3.0");
    assert_eq!(
        lp.resolved.as_deref(),
        Some("https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz")
    );
    assert_eq!(lp.integrity, LockIntegrity::Sri("sha512-XI5MPz==".into()));

    let scoped = entry(&entries, "@scope/pkg");
    assert_eq!(scoped.purl, "pkg:npm/@scope/pkg@2.0.0");

    // git deps stay listed (discovery) but carry no fetchable URL.
    let git = entry(&entries, "git-dep");
    assert_eq!(git.resolved, None);
    assert_eq!(git.integrity, LockIntegrity::None);
    // Nor does a local tarball: its integrity is of bytes no registry
    // serves, so no registry fetch may be verified against it.
    let local = entry(&entries, "local-tarball");
    assert_eq!(local.resolved, None);
    assert_eq!(local.integrity, LockIntegrity::None);

    // Workspace members, links, bundled deps, our vendored spec, the
    // unsafe-version entry, and the version-less node are all absent.
    for absent in [
        "member",
        "fixture",
        "bundled-dep",
        "vendored",
        "evil",
        "no-version",
    ] {
        assert!(
            !entries.iter().any(|e| e.name == absent),
            "{absent} must not be inventoried: {entries:?}"
        );
    }
}

#[tokio::test]
async fn shrinkwrap_wins_over_package_lock() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "package-lock.json", PACKAGE_LOCK).await;
    write(
        tmp.path(),
        "npm-shrinkwrap.json",
        r#"{ "lockfileVersion": 3, "packages": {
                 "node_modules/only-in-shrinkwrap": { "version": "9.9.9" } } }"#,
    )
    .await;

    let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert!(entries.iter().any(|e| e.name == "only-in-shrinkwrap"));
    assert!(!entries.iter().any(|e| e.name == "left-pad"));
}

/// The lock npm 10.9.9 writes when `host` ships `left-pad@1.3.0` in its
/// own tarball and the project uses `left-pad@1.2.0` itself.
const BUNDLING_LOCK: &str = r#"{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "app",
      "version": "1.0.0",
      "dependencies": { "left-pad": "1.2.0" },
      "devDependencies": { "host": "file:host-1.0.0.tgz" }
    },
    "node_modules/host": {
      "version": "1.0.0",
      "resolved": "file:host-1.0.0.tgz",
      "integrity": "sha512-q2kd8tM04zuXebB9bH8BF7YDulJA4nZNI9Ri7ydnoLok+oZTh/r/PKznDAC9U2J4kqPiYDzrHY5VeJNbbdTbPg==",
      "bundleDependencies": ["left-pad"],
      "dev": true,
      "dependencies": { "left-pad": "1.3.0" }
    },
    "node_modules/host/node_modules/left-pad": {
      "version": "1.3.0",
      "dev": true,
      "inBundle": true,
      "license": "WTFPL"
    },
    "node_modules/left-pad": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.2.0.tgz",
      "integrity": "sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==",
      "license": "WTFPL"
    }
  }
}
"#;

/// #2610: the inventory leaves out the copy a dependency bundles, and
/// `npm_bundled_purls_in` names it: between them they hold every release
/// the lock resolves, each once.
#[tokio::test]
async fn bundled_copies_are_named_beside_the_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "package-lock.json", BUNDLING_LOCK).await;
    let view = ProjectView::Disk(tmp.path());

    let listed: Vec<String> = inventory_project(tmp.path())
        .await
        .into_iter()
        .map(|e| e.purl)
        .collect();
    assert_eq!(listed, ["pkg:npm/host@1.0.0", "pkg:npm/left-pad@1.2.0"]);
    assert_eq!(
        npm_bundled_purls_in(&view).await,
        ["pkg:npm/left-pad@1.3.0"]
    );

    // The shared fixture: a scoped name, one copy under two bundlers, an
    // unsafe version and a version-less node.
    write(
        tmp.path(),
        "package-lock.json",
        r#"{ "lockfileVersion": 3, "packages": {
            "": { "name": "app", "version": "1.0.0" },
            "node_modules/a": { "version": "1.0.0", "bundleDependencies": ["@s/x", "evil", "bare"] },
            "node_modules/a/node_modules/@s/x": { "version": "2.0.0", "inBundle": true },
            "node_modules/a/node_modules/evil": { "version": "../../escape", "inBundle": true },
            "node_modules/a/node_modules/bare": { "inBundle": true },
            "node_modules/b": { "version": "1.0.0", "bundleDependencies": ["@s/x"] },
            "node_modules/b/node_modules/@s/x": { "version": "2.0.0", "inBundle": true }
        } }"#,
    )
    .await;
    assert_eq!(npm_bundled_purls_in(&view).await, ["pkg:npm/@s/x@2.0.0"]);
}

#[tokio::test]
async fn escaped_bundle_keys_count_only_in_the_selected_npm_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let view = ProjectView::Disk(tmp.path());
    let escaped = BUNDLING_LOCK.replace("inBundle", r"in\u0042undle");
    write(
        tmp.path(),
        "package-lock.json",
        &format!("\u{feff}{escaped}"),
    )
    .await;
    assert_eq!(
        npm_bundled_purls_in(&view).await,
        ["pkg:npm/left-pad@1.3.0"]
    );

    // The selected shrinkwrap has no bundle flags. Do not fall through
    // to the package lock, and still inventory the ordinary package.
    write(
        tmp.path(),
        "npm-shrinkwrap.json",
        r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}"#,
    )
    .await;
    assert!(npm_bundled_purls_in(&view).await.is_empty());
    let entries = inventory_project(tmp.path()).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].purl, "pkg:npm/a@1.0.0");
}

#[tokio::test]
async fn invalid_utf8_in_shrinkwrap_still_shadows_the_package_lock() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "package-lock.json", BUNDLING_LOCK).await;
    tokio::fs::write(tmp.path().join("npm-shrinkwrap.json"), [0xff])
        .await
        .unwrap();

    let view = ProjectView::Disk(tmp.path());
    assert!(npm_bundled_purls_in(&view).await.is_empty());
    let (entries, warnings) = inventory_project_diagnosed(tmp.path()).await;
    assert!(entries.is_empty());
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "npm_lock_invalid");
    assert!(warnings[0].detail.contains("npm-shrinkwrap.json"));
}

/// A copy the root project bundles installs from the lock like any other
/// entry (#1618), so the inventory holds it and it is not named twice.
#[tokio::test]
async fn a_root_bundle_is_inventoried_and_not_a_bundled_copy() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "package-lock.json",
        r#"{ "lockfileVersion": 3, "packages": {
            "": { "name": "app", "version": "1.0.0", "bundleDependencies": ["left-pad"],
                  "dependencies": { "left-pad": "1.3.0" } },
            "node_modules/left-pad": { "version": "1.3.0", "inBundle": true,
              "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz" }
        } }"#,
    )
    .await;
    let listed: Vec<String> = inventory_project(tmp.path())
        .await
        .into_iter()
        .map(|e| e.purl)
        .collect();
    assert_eq!(listed, ["pkg:npm/left-pad@1.3.0"]);
    assert!(npm_bundled_purls_in(&ProjectView::Disk(tmp.path()))
        .await
        .is_empty());
}

/// The bundled copies are read from the lock the inventory reads: the
/// shrinkwrap before `package-lock.json`, no lock that another manager's
/// lock shadows, and (like the inventory) no lockfileVersion 1 tree.
#[tokio::test]
async fn bundled_copies_come_from_the_lock_the_inventory_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let view = ProjectView::Disk(tmp.path());
    assert!(npm_bundled_purls_in(&view).await.is_empty(), "no lock");

    write(tmp.path(), "package-lock.json", BUNDLING_LOCK).await;
    write(
        tmp.path(),
        "npm-shrinkwrap.json",
        r#"{ "lockfileVersion": 3, "packages": {
            "": { "name": "app", "version": "1.0.0" },
            "node_modules/host": { "version": "1.0.0", "bundleDependencies": ["right-pad"] },
            "node_modules/host/node_modules/right-pad": { "version": "9.9.9", "inBundle": true }
        } }"#,
    )
    .await;
    assert_eq!(
        npm_bundled_purls_in(&view).await,
        ["pkg:npm/right-pad@9.9.9"]
    );
    tokio::fs::remove_file(tmp.path().join("npm-shrinkwrap.json"))
        .await
        .unwrap();

    // A pnpm project that kept a `package-lock.json` from before its
    // migration: pnpm installs nothing from it.
    write(
        tmp.path(),
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n",
    )
    .await;
    assert!(npm_bundled_purls_in(&view).await.is_empty(), "pnpm governs");

    // A pnpm lock the probe refuses beside the live npm lock (a pnpm to
    // npm migration): the router falls back to the npm lock, and so do
    // its bundled copies.
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V53_STALE).await;
    let (flavor, _) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::PackageLock);
    assert_eq!(
        npm_bundled_purls_in(&view).await,
        ["pkg:npm/left-pad@1.3.0"]
    );
    tokio::fs::remove_file(tmp.path().join("pnpm-lock.yaml"))
        .await
        .unwrap();

    write(
        tmp.path(),
        "package-lock.json",
        r#"{ "lockfileVersion": 1, "dependencies": {
            "host": { "version": "1.0.0", "dependencies": {
                "left-pad": { "version": "1.3.0", "bundled": true } } } } }"#,
    )
    .await;
    assert!(
        npm_bundled_purls_in(&view).await.is_empty(),
        "a v1 lock has no inventory either"
    );
}

#[tokio::test]
async fn legacy_v1_lock_without_packages_map_yields_none() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "package-lock.json",
        r#"{ "lockfileVersion": 1, "dependencies": { "left-pad": { "version": "1.3.0" } } }"#,
    )
    .await;
    assert!(inventory_npm_lock(tmp.path()).await.unwrap().is_none());
}

// ── pnpm ──────────────────────────────────────────────────────────────

const PNPM_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPz==}

  '@scope/pkg@2.0.0':
    resolution: {integrity: sha512-scoped==}

  peer-user@4.0.0(left-pad@1.3.0):
    resolution: {integrity: sha512-peer==}

  local-thing@file:packages/local:
    resolution: {directory: packages/local, type: directory}

  vendored@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/vendored-3.0.0.tgz:
    resolution: {integrity: sha512-ours==, tarball: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/vendored-3.0.0.tgz}

snapshots:

  left-pad@1.3.0: {}
";

#[tokio::test]
async fn pnpm_v9_keys_parse_with_peer_suffix_and_scoped_quoting() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Pnpm);

    assert_eq!(
        entry(&entries, "left-pad").integrity,
        LockIntegrity::Sri("sha512-XI5MPz==".into())
    );
    assert_eq!(entry(&entries, "@scope/pkg").version, "2.0.0");
    assert_eq!(entry(&entries, "peer-user").version, "4.0.0");
    // registry entries carry no URL in v9 — constructed at fetch time.
    assert_eq!(entry(&entries, "left-pad").resolved, None);
    // Exact set: the legacy v5/v6 grammars must not add or reshape v9
    // entries (local-thing and vendored stay skipped).
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("@scope/pkg".into(), "2.0.0".into()),
            ("left-pad".into(), "1.3.0".into()),
            ("peer-user".into(), "4.0.0".into()),
        ]
    );
}

/// A CRLF checkout of the same lock inventories identically: the
/// hosted rewriter's pnpm grammar (the one reader) is CRLF-blind, where
/// an exact `packages:` line match would see no section at all.
#[tokio::test]
async fn pnpm_crlf_lock_inventories_like_its_lf_twin() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "pnpm-lock.yaml",
        &PNPM_LOCK.replace('\n', "\r\n"),
    )
    .await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Pnpm);
    assert_eq!(
        entry(&entries, "left-pad").integrity,
        LockIntegrity::Sri("sha512-XI5MPz==".into()),
        "no stray \\r rides into the verifier"
    );
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("@scope/pkg".into(), "2.0.0".into()),
            ("left-pad".into(), "1.3.0".into()),
            ("peer-user".into(), "4.0.0".into()),
        ]
    );
}

fn sorted_pairs(entries: &[LockfileEntry]) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = entries
        .iter()
        .map(|e| (e.name.clone(), e.version.clone()))
        .collect();
    pairs.sort();
    pairs
}

// Real pnpm 7 shapes (lockfileVersion 5.4, captured from a pnpm 7.33.5
// install: slash-separated `/name/version` keys, no `@` at all), plus
// synthetic keys in the same grammar: scoped, `_peer@x`-suffixed,
// `_<hash>`-suffixed, and a non-default-registry key (no leading `/`)
// that must stay out fail-closed.
const PNPM_LOCK_V5: &str = "lockfileVersion: 5.4

specifiers:
  mkdirp: 0.5.5

dependencies:
  mkdirp: 0.5.5

packages:

  /minimist/1.2.8:
    resolution: {integrity: sha512-2yyAR8qBkN3YuheJanUpWC5U3bb5osDywNB8RzDVlDwDHbocAJveqqj1u8+SVD7jkWT4yvsHCpWqqWqAxb0zCA==}
    dev: false

  /mkdirp/0.5.5:
    resolution: {integrity: sha512-NKmAlESf6jMGym1++R0Ra7wvhV+wFW63FaSOFPwRahvea0gMUcGUhVeAg/0BC0wiv9ih5NYPB1Wn1UEI1/L+xQ==}
    hasBin: true
    dependencies:
      minimist: 1.2.8
    dev: false

  /@scope/pkg/2.0.0:
    resolution: {integrity: sha512-scoped==}
    dev: false

  /styled-thing/5.3.3_react@17.0.2:
    resolution: {integrity: sha512-peered==}
    dev: false

  /hashed-thing/1.0.0_abc123deadbeef:
    resolution: {integrity: sha512-hashed==}
    dev: false

  example.com/private-pkg/1.0.0:
    resolution: {integrity: sha512-registry==}
    dev: false
";

#[tokio::test]
async fn pnpm_v5_slash_keys_inventory_with_peer_and_hash_suffixes() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V5).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    // The legacy grammars route to the PnpmLegacy wiring flavor.
    assert_eq!(flavor, NpmLockFlavor::PnpmLegacy);
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("@scope/pkg".into(), "2.0.0".into()),
            ("hashed-thing".into(), "1.0.0".into()),
            ("minimist".into(), "1.2.8".into()),
            ("mkdirp".into(), "0.5.5".into()),
            ("styled-thing".into(), "5.3.3".into()),
        ]
    );
    assert_eq!(
        entry(&entries, "minimist").integrity,
        LockIntegrity::Sri(
            "sha512-2yyAR8qBkN3YuheJanUpWC5U3bb5osDywNB8RzDVlDwDHbocAJveqqj1u8+SVD7jkWT4yvsHCpWqqWqAxb0zCA=="
                .into()
        )
    );
    assert_eq!(entry(&entries, "minimist").purl, "pkg:npm/minimist@1.2.8");
}

// Real pnpm 8 shapes (lockfileVersion 6.0, captured from a pnpm 8.15.9
// install: v9's `name@version` behind a leading `/`), plus synthetic
// scoped and peer-parenthesized keys in the same grammar.
const PNPM_LOCK_V6: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  mkdirp:
    specifier: 0.5.5
    version: 0.5.5

packages:

  /minimist@1.2.8:
    resolution: {integrity: sha512-2yyAR8qBkN3YuheJanUpWC5U3bb5osDywNB8RzDVlDwDHbocAJveqqj1u8+SVD7jkWT4yvsHCpWqqWqAxb0zCA==}
    dev: false

  /mkdirp@0.5.5:
    resolution: {integrity: sha512-NKmAlESf6jMGym1++R0Ra7wvhV+wFW63FaSOFPwRahvea0gMUcGUhVeAg/0BC0wiv9ih5NYPB1Wn1UEI1/L+xQ==}
    hasBin: true
    dependencies:
      minimist: 1.2.8
    dev: false

  /@scope/pkg@2.0.0:
    resolution: {integrity: sha512-scoped==}
    dev: false

  /peer-user@4.0.0(left-pad@1.3.0):
    resolution: {integrity: sha512-peer==}
    dev: false
";

#[tokio::test]
async fn pnpm_v6_leading_slash_keys_inventory_with_peer_parens() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V6).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    // The legacy grammars route to the PnpmLegacy wiring flavor.
    assert_eq!(flavor, NpmLockFlavor::PnpmLegacy);
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("@scope/pkg".into(), "2.0.0".into()),
            ("minimist".into(), "1.2.8".into()),
            ("mkdirp".into(), "0.5.5".into()),
            ("peer-user".into(), "4.0.0".into()),
        ]
    );
    assert_eq!(
        entry(&entries, "mkdirp").integrity,
        LockIntegrity::Sri(
            "sha512-NKmAlESf6jMGym1++R0Ra7wvhV+wFW63FaSOFPwRahvea0gMUcGUhVeAg/0BC0wiv9ih5NYPB1Wn1UEI1/L+xQ=="
                .into()
        )
    );
    assert_eq!(
        entry(&entries, "@scope/pkg").purl,
        "pkg:npm/@scope/pkg@2.0.0"
    );
}

/// A pnpm→yarn-berry migration leaves a stale root pnpm-lock.yaml behind
/// a `.pnp.cjs` loader. The probe's refusal there is a yarn refusal, not
/// a pnpm one — the legacy-lock fallback must NOT inventory the stale
/// lock as the live dependency set; the yarn-PnP diagnosis propagates
/// instead.
#[tokio::test]
async fn stale_pnpm_lock_behind_yarn_berry_pnp_marker_is_not_inventoried() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK).await;
    write(tmp.path(), ".pnp.cjs", "/* yarn berry PnP loader */").await;
    let diag = inventory_npm_lock(tmp.path()).await.unwrap_err();
    assert_eq!(
        diag.code, "vendor_yarn_berry_unsupported",
        "a stale pnpm-lock.yaml behind a yarn-berry PnP marker must not be inventoried"
    );
}

/// A `package-lock.json` (or shrinkwrap) that is there but is not JSON
/// lists packages nobody can read: the inventory says so, naming the file
/// and the parse error, instead of reading as a project with no
/// dependencies. A lock that parses, and a project with no lock, yield no
/// diagnosis.
#[tokio::test]
async fn unparseable_package_lock_yields_a_diagnosis_naming_the_file() {
    for lock in ["package-lock.json", "npm-shrinkwrap.json"] {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "package.json",
            r#"{"name":"x","version":"1.0.0"}"#,
        )
        .await;
        write(tmp.path(), lock, "this is not json").await;
        let (entries, unsupported) = inventory_project_diagnosed(tmp.path()).await;
        assert!(entries.is_empty(), "{lock}: {entries:?}");
        assert_eq!(unsupported.len(), 1, "{lock}: {unsupported:?}");
        assert_eq!(unsupported[0].code, "npm_lock_invalid", "{lock}");
        assert_eq!(
            unsupported[0].detail,
            format!(
                "{lock} is not valid JSON (expected ident at line 1 column 2), so the packages \
                 it lists were NOT scanned. Fix or regenerate it (`npm install \
                 --package-lock-only`) and run again."
            )
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "package.json",
        r#"{"name":"x","version":"1.0.0"}"#,
    )
    .await;
    assert!(inventory_project_diagnosed(tmp.path()).await.1.is_empty());
    write(tmp.path(), "package-lock.json", PACKAGE_LOCK).await;
    let (entries, unsupported) = inventory_project_diagnosed(tmp.path()).await;
    assert!(!entries.is_empty());
    assert!(unsupported.is_empty(), "{unsupported:?}");
}

/// A malformed binary lock fails closed with format context, including
/// beside a different package manager's lock. A text Bun lock wins.
#[tokio::test]
async fn malformed_bun_lockb_yields_a_diagnosis_without_inventorying_siblings() {
    for sibling in [
        None,
        Some(("pnpm-lock.yaml", PNPM_LOCK)),
        Some(("yarn.lock", YARN_CLASSIC)),
        Some(("package-lock.json", PACKAGE_LOCK)),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        if let Some((name, content)) = sibling {
            write(tmp.path(), name, content).await;
        }
        write(tmp.path(), "bun.lockb", "\0binary").await;
        let diag = inventory_npm_lock(tmp.path()).await.unwrap_err();
        assert_eq!(diag.code, "bun_lockb_invalid");
        assert!(diag.detail.contains("bun.lockb"), "{}", diag.detail);
        let (entries, unsupported) = inventory_project_diagnosed(tmp.path()).await;
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(unsupported, vec![diag]);

        write(tmp.path(), "bun.lock", BUN_LOCK).await;
        let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
        assert_eq!(flavor, NpmLockFlavor::Bun);
        assert_eq!(entry(&entries, "left-pad").version, "1.3.0");
        assert!(inventory_project_diagnosed(tmp.path()).await.1.is_empty());
    }
}

#[tokio::test]
async fn bun_binary_inventory_works_without_an_install_or_runtime() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bun-lockb");
    for version in [
        "0.1.1", "0.6.7", "0.6.8", "0.8.1", "1.0.0", "1.0.36", "1.1.0", "1.1.38", "1.1.45",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let bytes = std::fs::read(fixtures.join(version).join("bun.lockb")).unwrap();
        tokio::fs::write(tmp.path().join("bun.lockb"), &bytes)
            .await
            .unwrap();
        let (entries, diagnoses) = inventory_project_diagnosed(tmp.path()).await;
        assert!(diagnoses.is_empty(), "Bun {version}: {diagnoses:?}");
        assert_eq!(
            sorted_pairs(&entries),
            vec![
                ("is-number".into(), "7.0.0".into()),
                ("minimist".into(), "1.2.2".into())
            ],
            "Bun {version}"
        );
        let minimist = entry(&entries, "minimist");
        assert!(
            minimist
                .resolved
                .as_deref()
                .is_some_and(|url| url.ends_with("minimist-1.2.2.tgz")),
            "Bun {version}: {minimist:?}"
        );
        assert!(
            super::super::bun_lock::preflight_vendor(tmp.path())
                .await
                .is_ok(),
            "Bun {version}"
        );
        assert_eq!(
            tokio::fs::read(tmp.path().join("bun.lockb")).await.unwrap(),
            bytes,
            "discovery/preflight must preserve Bun {version} bytes"
        );
        assert!(!tmp.path().join("bun.lock").exists());
        assert!(!tmp.path().join("node_modules").exists());
    }
}

/// A pnpm-lock.yaml whose lockfileVersion the probe refuses — pnpm 6
/// wrote 5.3; only 5.4/6.0/9.0 route to a backend. This is the shape
/// that reaches the version-refusal discovery fallback, where a live
/// sibling lock may be sitting beside it after a migration.
const PNPM_LOCK_V53_STALE: &str = "lockfileVersion: 5.3

packages:

  /dead-pnpm-dep/1.0.0:
    resolution: {integrity: sha512-dead==}
";

/// A pnpm→yarn migration leaves a version-refused pnpm-lock.yaml beside
/// the live yarn.lock. The probe checks pnpm-lock.yaml BEFORE yarn.lock,
/// so its refusal says nothing about the sibling — the fallback must
/// surface the LIVE yarn resolutions, not the dead pnpm ones.
#[tokio::test]
async fn stale_pnpm_lock_beside_live_yarn_classic_yields_yarn_entries() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V53_STALE).await;
    write(tmp.path(), "yarn.lock", YARN_CLASSIC).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::YarnClassic);
    assert_eq!(entry(&entries, "left-pad").version, "1.3.0");
    assert!(
        !entries.iter().any(|e| e.name == "dead-pnpm-dep"),
        "dead pnpm resolutions must not pose as the live set: {entries:?}"
    );
}

/// Same migration hazard toward yarn berry (node-modules linker: no PnP
/// marker, so the pnpm version refusal is what fires).
#[tokio::test]
async fn stale_pnpm_lock_beside_live_yarn_berry_yields_berry_entries() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V53_STALE).await;
    write(tmp.path(), "yarn.lock", YARN_BERRY).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::YarnBerry);
    assert_eq!(entry(&entries, "left-pad").version, "1.3.0");
    assert!(
        !entries.iter().any(|e| e.name == "dead-pnpm-dep"),
        "dead pnpm resolutions must not pose as the live set: {entries:?}"
    );
}

/// Same migration hazard toward npm: the live package-lock.json wins
/// over the version-refused pnpm lock.
#[tokio::test]
async fn stale_pnpm_lock_beside_live_package_lock_yields_npm_entries() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V53_STALE).await;
    write(tmp.path(), "package-lock.json", PACKAGE_LOCK).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::PackageLock);
    assert_eq!(entry(&entries, "left-pad").version, "1.3.0");
    assert!(
        !entries.iter().any(|e| e.name == "dead-pnpm-dep"),
        "dead pnpm resolutions must not pose as the live set: {entries:?}"
    );
}

/// A version-refused pnpm lock ALONE is a genuine old-pnpm project (no
/// migration happened) — the discovery fallback must still read it.
#[tokio::test]
async fn unsupported_pnpm_lock_alone_is_still_inventoried() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V53_STALE).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Pnpm);
    assert_eq!(entry(&entries, "dead-pnpm-dep").version, "1.0.0");
}

/// pnpm→bun migration with the TEXT bun.lock: the router routes Bun at
/// its bun step, which runs BEFORE the pnpm sniff, so no refusal (and no
/// fallback) ever fires — bun's entries are the inventory. Pinned here
/// because it is the router-precedence twin of the sibling checks above.
#[tokio::test]
async fn stale_pnpm_lock_beside_bun_lock_routes_to_bun() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V53_STALE).await;
    write(tmp.path(), "bun.lock", BUN_LOCK).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Bun);
    assert_eq!(entry(&entries, "left-pad").version, "1.3.0");
    assert!(
        !entries.iter().any(|e| e.name == "dead-pnpm-dep"),
        "dead pnpm resolutions must not pose as the live set: {entries:?}"
    );
}

/// A live sibling lock FILE that yields no entries (here: an empty
/// package-lock, as a fresh dep-less `npm install` writes) still proves
/// the migration happened — the dead pnpm resolutions must stay out even
/// though there is nothing live to return.
#[tokio::test]
async fn stale_pnpm_lock_beside_empty_live_lock_yields_none() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK_V53_STALE).await;
    write(
        tmp.path(),
        "package-lock.json",
        r#"{ "lockfileVersion": 3, "packages": { "": {} } }"#,
    )
    .await;
    assert!(
        inventory_npm_lock(tmp.path()).await.unwrap().is_none(),
        "an empty live sibling must not resurrect the dead pnpm resolutions"
    );
}

// ── shrinkwrap.yaml (pnpm 1/2) ──────────────────────────────────────────

/// The exact grammar a real pnpm 2 install writes (shrinkwrapVersion 3):
/// v5-style `/name/version` keys, BLOCK-mapped `resolution:` (integrity nested on its own line — every
/// pnpm-lock.yaml generation writes the inline `{…}` flow map instead),
/// quoted top-level `registry:`, and a transitive dep (`minimist`)
/// listed only under `packages:`.
const SHRINKWRAP_YAML: &str = "dependencies:
  left-pad: 1.3.0
  mkdirp: 0.5.5
packages:
  /left-pad/1.3.0:
    deprecated: use String.prototype.padStart()
    dev: false
    resolution:
      integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==
  /minimist/1.2.8:
    dev: false
    resolution:
      integrity: sha512-2yyAR8qBkN3YuheJanUpWC5U3bb5osDywNB8RzDVlDwDHbocAJveqqj1u8+SVD7jkWT4yvsHCpWqqWqAxb0zCA==
  /mkdirp/0.5.5:
    dependencies:
      minimist: 1.2.8
    dev: false
    hasBin: true
    resolution:
      integrity: sha512-NKmAlESf6jMGym1++R0Ra7wvhV+wFW63FaSOFPwRahvea0gMUcGUhVeAg/0BC0wiv9ih5NYPB1Wn1UEI1/L+xQ==
registry: 'https://registry.npmjs.org/'
shrinkwrapMinorVersion: 9
shrinkwrapVersion: 3
specifiers:
  left-pad: 1.3.0
  mkdirp: 0.5.5
";

/// A pnpm <=2 project (shrinkwrap.yaml, no pnpm-lock.yaml, no other
/// lock) must be inventoried through the shrinkwrap fallback: same v5
/// key grammar, integrity read from the BLOCK-mapped resolution —
/// without it such projects report lockfileOnlyPackages=0 despite the
/// lock listing everything.
#[tokio::test]
async fn shrinkwrap_yaml_inventories_pnpm_legacy_project() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "shrinkwrap.yaml", SHRINKWRAP_YAML).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path())
        .await
        .unwrap()
        .expect("shrinkwrap.yaml must be inventoried");
    assert_eq!(flavor, NpmLockFlavor::PnpmLegacy);
    assert_eq!(entries.len(), 3, "all three packages entries: {entries:?}");

    let lp = entry(&entries, "left-pad");
    assert_eq!(lp.version, "1.3.0");
    assert_eq!(lp.purl, "pkg:npm/left-pad@1.3.0");
    assert_eq!(
        lp.integrity,
        LockIntegrity::Sri(
            "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/\
                 aVx2HrNcqQGsdot8ghrjyrvMCoEA=="
                .into()
        ),
        "block-mapped resolution integrity must be captured"
    );
    assert_eq!(lp.resolved, None, "no tarball recorded → registry URL");

    // The transitive dep (a dependencies: child inside mkdirp's entry
    // must not shadow it) and the binary-carrying dep both inventory.
    assert_eq!(entry(&entries, "minimist").version, "1.2.8");
    assert_eq!(entry(&entries, "mkdirp").version, "0.5.5");
}

/// A root pnpm-lock.yaml wins over shrinkwrap.yaml: the flavor probe
/// recognizes the modern lock, so the legacy fallback never runs — a
/// leftover shrinkwrap.yaml from a long-ago pnpm upgrade must not
/// inject dead resolutions.
#[tokio::test]
async fn pnpm_lock_wins_over_stale_shrinkwrap_yaml() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK).await;
    write(tmp.path(), "shrinkwrap.yaml", SHRINKWRAP_YAML).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Pnpm);
    assert!(
        !entries.iter().any(|e| e.name == "mkdirp"),
        "shrinkwrap-only entries must not leak in: {entries:?}"
    );
}

/// Same stale-lock hazard as the pnpm-lock fallbacks: a shrinkwrap.yaml
/// behind another family's marker (yarn-berry PnP here — the probe
/// refuses with a NON-missing code) is migration debris, not the live
/// dependency set; the yarn-PnP diagnosis propagates instead.
#[tokio::test]
async fn stale_shrinkwrap_behind_yarn_berry_pnp_marker_is_not_inventoried() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "shrinkwrap.yaml", SHRINKWRAP_YAML).await;
    write(tmp.path(), ".pnp.cjs", "/* yarn berry PnP loader */").await;
    let diag = inventory_npm_lock(tmp.path()).await.unwrap_err();
    assert_eq!(
        diag.code, "vendor_yarn_berry_unsupported",
        "a shrinkwrap.yaml behind a yarn-berry PnP marker must not be inventoried"
    );
}

/// pnpm's own `node-linker=pnp` layout (`.pnp.cjs` + pnpm store + lock,
/// no yarn.lock) refuses with the pnpm-specific PnP code, which
/// PROPAGATES as the layout diagnosis rather than falling back to the
/// lock read — under PnP the installed-tree crawl is also structurally
/// empty, so the honest answer is the refusal, not a lock-only
/// inventory posing as a served project (see
/// `pnp_layouts_propagate_the_diagnosis_instead_of_yielding_none`).
#[tokio::test]
async fn pnpm_pnp_layout_propagates_the_diagnosis() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK).await;
    write(tmp.path(), ".pnp.cjs", "/* pnpm node-linker=pnp loader */").await;
    write_nested(tmp.path(), "node_modules/.modules.yaml", "").await;

    let diag = inventory_npm_lock(tmp.path()).await.unwrap_err();
    assert_eq!(diag.code, "vendor_pnpm_pnp_unsupported");
}

// ── Rush monorepo ───────────────────────────────────────────────────────

/// Write `content` to `rel` under `root`, creating parent dirs.
async fn write_nested(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    tokio::fs::create_dir_all(path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(path, content).await.unwrap();
}

#[tokio::test]
async fn rush_monorepo_inventories_common_and_subspace_locks() {
    // No root package.json/lock — only rush.json plus the generated
    // source-of-truth lock under common/config and one subspace lock.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", r#"{"rushVersion":"5.0.0"}"#).await;
    write_nested(tmp.path(), "common/config/rush/pnpm-lock.yaml", PNPM_LOCK).await;
    write_nested(
        tmp.path(),
        "common/config/subspaces/frontend/pnpm-lock.yaml",
        "lockfileVersion: '9.0'

packages:

  only-in-subspace@9.9.9:
    resolution: {integrity: sha512-sub==}
",
    )
    .await;

    // No lock is routed (Rush's are no flavor's), and both are read.
    assert!(inventory_npm_lock(tmp.path()).await.unwrap().is_none());
    let entries = inventory_npm_trees(tmp.path()).await.unwrap();
    // Union across the common lock and the subspace lock.
    assert_eq!(entry(&entries, "left-pad").version, "1.3.0");
    assert_eq!(entry(&entries, "only-in-subspace").version, "9.9.9");
}

#[tokio::test]
async fn rush_json_without_any_lock_yields_none() {
    // rush.json but no common/subspace lock at all: nothing to inventory.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", RUSH_JSON).await;
    assert!(inventory_npm_lock(tmp.path()).await.unwrap().is_none());
    assert!(inventory_npm_trees(tmp.path()).await.unwrap().is_empty());
}

/// Lock-model divergence N12: Rush's locks are their own install trees,
/// read whenever `rush.json` is present — beside a root lock too, as
/// hosted mode and lockfile discovery read them.
#[tokio::test]
async fn rush_locks_are_read_beside_the_root_lock() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", RUSH_JSON).await;
    write(tmp.path(), "pnpm-lock.yaml", PNPM_LOCK).await;
    write_nested(
        tmp.path(),
        RUSH_COMMON_LOCK,
        "lockfileVersion: '9.0'

packages:

  only-in-common@1.0.0:
    resolution: {integrity: sha512-common==}
",
    )
    .await;

    // The routed lock keeps its flavor and holds only its own entries
    // (Rush's are no flavor's).
    let (flavor, routed) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Pnpm);
    assert!(!routed.iter().any(|e| e.name == "only-in-common"));
    let entries = inventory_npm_trees(tmp.path()).await.unwrap();
    assert!(entries.iter().any(|e| e.name == "left-pad"));
    assert!(
        entries.iter().any(|e| e.name == "only-in-common"),
        "the Rush common lock is read beside the root lock: {entries:?}"
    );

    // Beside another family's lock too.
    tokio::fs::remove_file(tmp.path().join("pnpm-lock.yaml"))
        .await
        .unwrap();
    write(tmp.path(), "package-lock.json", PACKAGE_LOCK).await;
    let (flavor, routed) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::PackageLock);
    assert!(!routed.iter().any(|e| e.name == "only-in-common"));
    let entries = inventory_npm_trees(tmp.path()).await.unwrap();
    assert!(
        entries.iter().any(|e| e.name == "only-in-common"),
        "{entries:?}"
    );
    // The project union lists them too.
    assert!(inventory_project(tmp.path())
        .await
        .iter()
        .any(|e| e.name == "only-in-common"));

    // Without rush.json they are not Rush's.
    tokio::fs::remove_file(tmp.path().join("rush.json"))
        .await
        .unwrap();
    let entries = inventory_npm_trees(tmp.path()).await.unwrap();
    assert!(
        !entries.iter().any(|e| e.name == "only-in-common"),
        "{entries:?}"
    );
}

/// The env document's registry instance of a
/// release comes first in the lock and may carry the only verifier (the
/// project's hosted instance loses its pin under `lockfile=false`), but a
/// config dependency never stands in for the project's own copy: the
/// collapsed view keeps the project's hosted instance, and the
/// every-instance view (ledger liveness) keeps both.
#[tokio::test]
async fn env_document_instances_never_displace_project_instances() {
    let uuid = "1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab";
    let url =
        format!("https://patch.socket.dev/patch/npm/left-pad/1.3.0/tok/{uuid}/left-pad-1.3.0.tgz");
    let lock = format!(
        "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies:\n      \
         left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  \
         left-pad@1.3.0:\n    resolution: {{integrity: sha512-UPSTREAM==}}\n\n---\n\
         lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@1.3.0:\n    \
         resolution: {{integrity: sha512-PATCHED==, tarball: {url}}}\n"
    );
    for lockfile_off in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "pnpm-lock.yaml", &lock).await;
        if lockfile_off {
            write(tmp.path(), ".npmrc", "lockfile=false\n").await;
        }
        let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
        let left = entry(&entries, "left-pad");
        assert_eq!(
            left.resolved.as_deref(),
            Some(url.as_str()),
            "{lockfile_off}"
        );
        assert!(!left.pnpm_env, "{lockfile_off}");
        let every: Vec<_> = inventory_project_every_lock(tmp.path())
            .await
            .into_iter()
            .filter(|e| e.name == "left-pad")
            .map(|e| (e.pnpm_env, e.resolved))
            .collect();
        assert_eq!(
            every,
            [(true, None), (false, Some(url.clone()))],
            "{lockfile_off}"
        );
    }
}

/// Lock-model divergence N14: with pnpm's `lockfile` setting off, pnpm
/// never reads the lock, so a Socket-hosted pin in it is no lockfile
/// basis. Lockfile discovery keeps the ref and withholds its pin; the
/// inventory keeps the entry (and its hosted url) and drops its
/// integrity, so nothing fetches or verifies against it. Registry entries
/// keep theirs. Rush runs pnpm
/// with settings of its own, so its locks are untouched (as in discovery).
#[tokio::test]
async fn pnpm_lockfile_off_withholds_hosted_pins() {
    let uuid = "1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab";
    let url =
        format!("https://patch.socket.dev/patch/npm/left-pad/1.3.0/tok/{uuid}/left-pad-1.3.0.tgz");
    let lock = format!(
        "lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@1.3.0:\n    \
         resolution: {{integrity: sha512-PATCHED==, tarball: {url}}}\n\n  \
         right-pad@2.0.0:\n    resolution: {{integrity: sha512-UPSTREAM==}}\n"
    );
    let integrity = |entries: &[LockfileEntry], name: &str| entry(entries, name).integrity.clone();
    for (setting, withheld) in [
        (None, false),
        (Some((".npmrc", "lockfile=false\n")), true),
        (Some(("pnpm-workspace.yaml", "lockfile: false\n")), true),
        (Some((".npmrc", "lockfile=true\n")), false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "pnpm-lock.yaml", &lock).await;
        if let Some((file, text)) = setting {
            write(tmp.path(), file, text).await;
        }
        let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
        let left = entry(&entries, "left-pad");
        assert_eq!(left.resolved.as_deref(), Some(url.as_str()), "{setting:?}");
        assert_eq!(
            integrity(&entries, "left-pad"),
            if withheld {
                LockIntegrity::None
            } else {
                LockIntegrity::Sri("sha512-PATCHED==".into())
            },
            "{setting:?}"
        );
        assert_eq!(
            integrity(&entries, "right-pad"),
            LockIntegrity::Sri("sha512-UPSTREAM==".into()),
            "{setting:?}"
        );
    }

    // Rush: the setting is not Rush's, so its lock keeps the pin.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", RUSH_JSON).await;
    write(tmp.path(), ".npmrc", "lockfile=false\n").await;
    write_nested(tmp.path(), RUSH_COMMON_LOCK, &lock).await;
    let entries = inventory_npm_trees(tmp.path()).await.unwrap();
    assert_eq!(
        integrity(&entries, "left-pad"),
        LockIntegrity::Sri("sha512-PATCHED==".into())
    );

    // A directory named rush.json is not Rush (the gate discovery shares,
    // `is_rush`), so the root lock still loses the pin.
    let tmp = tempfile::tempdir().unwrap();
    write_nested(tmp.path(), "rush.json/placeholder", "").await;
    write(tmp.path(), ".npmrc", "lockfile=false\n").await;
    write(tmp.path(), "pnpm-lock.yaml", &lock).await;
    let entries = inventory_npm_trees(tmp.path()).await.unwrap();
    assert_eq!(integrity(&entries, "left-pad"), LockIntegrity::None);
    let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(integrity(&entries, "left-pad"), LockIntegrity::None);
}

/// The inventory twin of discovery's
/// `pnpm_rush_without_subspaces_and_unsafe_subspace_names`: a subspace dir
/// whose name is not a safe path segment is never read, so the inventory
/// lists no package that discovery skips.
#[tokio::test]
async fn rush_skips_unsafe_subspace_names() {
    // Memory: every platform, both unsafe spellings.
    let mut project = MemoryProject::new();
    project.insert_text("rush.json", RUSH_JSON);
    project.insert_text(RUSH_COMMON_LOCK, PNPM_LOCK);
    project.insert_text("common/config/subspaces/a:b/pnpm-lock.yaml", OUTSIDE_LOCK);
    project.insert_text("common/config/subspaces/a\\b/pnpm-lock.yaml", OUTSIDE_LOCK);
    let names = npm_inventory_names(&ProjectView::Memory(&project)).await;
    assert!(names.contains(&"left-pad".to_string()), "{names:?}");
    assert!(!names.contains(&"only-outside".to_string()), "{names:?}");

    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", RUSH_JSON).await;
    write_nested(tmp.path(), RUSH_COMMON_LOCK, PNPM_LOCK).await;
    // `:` is not a legal Windows path character: Unix only.
    if cfg!(unix) {
        write_nested(
            tmp.path(),
            "common/config/subspaces/a:b/pnpm-lock.yaml",
            OUTSIDE_LOCK,
        )
        .await;
    }
    let snapshot = DiskSnapshot::new(tmp.path());
    for view in [
        ProjectView::Disk(tmp.path()),
        ProjectView::Snapshot(&snapshot),
    ] {
        let names = npm_inventory_names(&view).await;
        assert!(names.contains(&"left-pad".to_string()), "{names:?}");
        assert!(
            !names.contains(&"only-outside".to_string()),
            "an unsafe subspace name must not be read: {names:?}"
        );
    }
}

const RUSH_JSON: &str = r#"{"rushVersion":"5.0.0"}"#;
const RUSH_COMMON_LOCK: &str = "common/config/rush/pnpm-lock.yaml";
/// A lock whose only package marks a read the inventory must not make.
const OUTSIDE_LOCK: &str = "lockfileVersion: '9.0'

packages:

  only-outside@1.0.0:
    resolution: {integrity: sha512-outside==}
";

/// The sorted package names the npm-family inventory lists through `view`
/// (empty when it lists none).
async fn npm_inventory_names(view: &ProjectView<'_>) -> Vec<String> {
    let entries = super::npm_family::inventory_npm_trees_raw_in(view)
        .await
        .unwrap();
    let mut names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
    names.sort();
    names
}

// The inventory's `rush.json` gate is discovery's (`exists_no_follow`
// through the view), pinned by the four `rush_gate_*` tests below.

/// A rush.json only in a Snapshot's overlay counts.
#[tokio::test]
async fn rush_gate_sees_the_snapshot_overlay() {
    let tmp = tempfile::tempdir().unwrap();
    write_nested(tmp.path(), RUSH_COMMON_LOCK, PNPM_LOCK).await;
    let snapshot = DiskSnapshot::new(tmp.path());
    snapshot.overlay("rush.json", RUSH_JSON.as_bytes());
    let names = npm_inventory_names(&ProjectView::Snapshot(&snapshot)).await;
    assert!(names.contains(&"left-pad".to_string()), "{names:?}");
}

/// The gate probes through the view, so a tracked snapshot's recording
/// stays reusable and covers `rush.json`.
#[tokio::test]
async fn rush_gate_keeps_the_recording_reusable() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", RUSH_JSON).await;
    write_nested(tmp.path(), RUSH_COMMON_LOCK, PNPM_LOCK).await;
    let tracked = DiskSnapshot::tracked(tmp.path());
    tracked.begin_recording();
    let names = npm_inventory_names(&ProjectView::Snapshot(&tracked)).await;
    assert!(names.contains(&"left-pad".to_string()), "{names:?}");
    let reads = tracked
        .end_recording()
        .expect("the rush gate must not read around the view");
    assert!(!reads.is_empty());
}

/// A dangling rush.json symlink is not Rush (Rush cannot load it): hosted
/// mode's gate, which discovery and the inventory share.
#[cfg(unix)]
#[tokio::test]
async fn rush_gate_ignores_a_dangling_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    write_nested(tmp.path(), RUSH_COMMON_LOCK, PNPM_LOCK).await;
    std::os::unix::fs::symlink("missing.json", tmp.path().join("rush.json")).unwrap();
    assert!(!super::pnpm::is_rush(ProjectView::Disk(tmp.path())).await);
    let names = npm_inventory_names(&ProjectView::Disk(tmp.path())).await;
    assert!(!names.contains(&"left-pad".to_string()), "{names:?}");
}

/// An implied in-memory directory named rush.json is not Rush either; a
/// link to a regular rush.json is.
#[tokio::test]
async fn rush_gate_ignores_a_memory_implied_dir() {
    let mut project = MemoryProject::new();
    project.insert_present("rush.json/placeholder");
    project.insert_text(RUSH_COMMON_LOCK, PNPM_LOCK);
    assert!(!super::pnpm::is_rush(ProjectView::Memory(&project)).await);
    let names = npm_inventory_names(&ProjectView::Memory(&project)).await;
    assert!(!names.contains(&"left-pad".to_string()), "{names:?}");
}

/// On disk a symlink to a regular rush.json counts, as hosted's
/// `is_file` gate always counted it.
#[cfg(unix)]
#[tokio::test]
async fn rush_gate_counts_a_link_to_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "real-rush.json", RUSH_JSON).await;
    write_nested(tmp.path(), RUSH_COMMON_LOCK, PNPM_LOCK).await;
    std::os::unix::fs::symlink("real-rush.json", tmp.path().join("rush.json")).unwrap();
    let names = npm_inventory_names(&ProjectView::Disk(tmp.path())).await;
    assert!(names.contains(&"left-pad".to_string()), "{names:?}");
}

/// The member-lock reader skips a Rush monorepo on the same gate as
/// discovery (which reads Rush's locks there, never the members').
#[tokio::test]
async fn rush_member_locks_gate_matches_discovery() {
    let mut project = MemoryProject::new();
    project.insert_text("pnpm-workspace.yaml", "packages:\n  - packages/*\n");
    project.insert_text(".npmrc", "shared-workspace-lockfile=false\n");
    project.insert_text("packages/a/package.json", "{}");
    project.insert_text("packages/a/pnpm-lock.yaml", OUTSIDE_LOCK);
    let view = ProjectView::Memory(&project);
    assert!(
        !super::pnpm::inventory_pnpm_member_locks_in(&view)
            .await
            .is_empty(),
        "the fixture must list a member lock without rush.json"
    );
    // An implied directory named rush.json is not Rush: members still count.
    project.insert_present("rush.json/placeholder");
    let view = ProjectView::Memory(&project);
    assert!(!super::pnpm::inventory_pnpm_member_locks_in(&view)
        .await
        .is_empty());
    let mut project = project.clone();
    project.remove("rush.json/placeholder");
    project.insert_text("rush.json", RUSH_JSON);
    let view = ProjectView::Memory(&project);
    let members = super::pnpm::inventory_pnpm_member_locks_in(&view).await;
    assert!(members.is_empty(), "{members:?}");
}

/// Rush's lock dirs are read only through real directories: a symlinked
/// `common`, `common/config`, `common/config/rush` or
/// `common/config/subspaces` could point the read at another repository.
#[cfg(unix)]
#[tokio::test]
async fn rush_refuses_symlinked_lock_dirs() {
    use std::os::unix::fs::symlink;
    let outside = tempfile::tempdir().unwrap();
    write_nested(outside.path(), "rush/pnpm-lock.yaml", OUTSIDE_LOCK).await;
    write_nested(outside.path(), "subspaces/x/pnpm-lock.yaml", OUTSIDE_LOCK).await;
    write_nested(
        outside.path(),
        "common/config/rush/pnpm-lock.yaml",
        OUTSIDE_LOCK,
    )
    .await;
    let rels = |root: &Path| {
        let root = root.to_path_buf();
        async move { super::pnpm::rush_lock_rels(ProjectView::Disk(&root)).await }
    };

    // A symlinked subspaces dir: the real common lock alone.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", RUSH_JSON).await;
    write_nested(tmp.path(), RUSH_COMMON_LOCK, PNPM_LOCK).await;
    symlink(
        outside.path().join("subspaces"),
        tmp.path().join("common/config/subspaces"),
    )
    .unwrap();
    assert_eq!(rels(tmp.path()).await, vec![RUSH_COMMON_LOCK.to_string()]);
    let names = npm_inventory_names(&ProjectView::Disk(tmp.path())).await;
    assert!(names.contains(&"left-pad".to_string()), "{names:?}");
    assert!(!names.contains(&"only-outside".to_string()), "{names:?}");

    // A symlinked common/config/rush: no common lock.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", RUSH_JSON).await;
    tokio::fs::create_dir_all(tmp.path().join("common/config"))
        .await
        .unwrap();
    symlink(
        outside.path().join("rush"),
        tmp.path().join("common/config/rush"),
    )
    .unwrap();
    assert!(rels(tmp.path()).await.is_empty());
    assert!(npm_inventory_names(&ProjectView::Disk(tmp.path()))
        .await
        .is_empty());

    // A symlinked `common`: nothing under it.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "rush.json", RUSH_JSON).await;
    symlink(outside.path().join("common"), tmp.path().join("common")).unwrap();
    assert!(rels(tmp.path()).await.is_empty());
    assert!(npm_inventory_names(&ProjectView::Disk(tmp.path()))
        .await
        .is_empty());
}

// ── yarn classic ──────────────────────────────────────────────────────

const YARN_CLASSIC: &str = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


\"@scope/pkg@^2.0.0\":
  version \"2.0.0\"
  resolved \"https://registry.yarnpkg.com/@scope/pkg/-/pkg-2.0.0.tgz#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"
  integrity sha512-scoped==

left-pad@1.3.0, left-pad@^1.3.0:
  version \"1.3.0\"
  resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"
  integrity sha512-XI5MPz==

old-school@0.1.0:
  version \"0.1.0\"
  resolved \"https://registry.yarnpkg.com/old-school/-/old-school-0.1.0.tgz#cccccccccccccccccccccccccccccccccccccccc\"

aliased@npm:real-name@^3.0.0:
  version \"3.0.0\"
  resolved \"https://registry.yarnpkg.com/real-name/-/real-name-3.0.0.tgz#dddddddddddddddddddddddddddddddddddddddd\"
  integrity sha512-alias==
";

#[tokio::test]
async fn yarn_classic_blocks_yield_resolved_sha1_and_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "yarn.lock", YARN_CLASSIC).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::YarnClassic);

    let lp = entry(&entries, "left-pad");
    assert_eq!(
        lp.resolved.as_deref(),
        Some("https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz"),
        "the #sha1 fragment is split off the URL"
    );
    assert_eq!(lp.integrity, LockIntegrity::Sri("sha512-XI5MPz==".into()));

    // Integrity-less old locks fall back to the sha1 fragment.
    assert_eq!(
        entry(&entries, "old-school").integrity,
        LockIntegrity::Sha1Hex("c".repeat(40))
    );

    // `alias@npm:real@range` resolves to the real name.
    assert!(entries.iter().any(|e| e.name == "real-name"));
    assert_eq!(entry(&entries, "@scope/pkg").version, "2.0.0");
}

/// A git resolution's `#<commit>` fragment is not a tarball sha1: the
/// entry carries no integrity, so no registry fetch (or fetch deferred
/// behind the patch service) treats it as a verifiable registry package.
#[tokio::test]
async fn yarn_classic_git_resolution_fragment_is_not_an_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "yarn.lock",
        "# yarn lockfile v1\n\n\
         \"from-git@git+https://github.com/o/from-git.git\":\n\
         \x20 version \"1.0.0\"\n\
         \x20 resolved \"git+https://github.com/o/from-git.git#0123456789abcdef0123456789abcdef01234567\"\n",
    )
    .await;
    let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    let e = entry(&entries, "from-git");
    assert_eq!(e.resolved, None);
    assert_eq!(e.integrity, LockIntegrity::None);
}

/// The same holds for a git repository reached over plain https (a
/// `.git` URL or a codeload tarball), and an `integrity` field on such a
/// block is not a registry integrity either; a registry tarball keeps
/// both.
#[tokio::test]
async fn yarn_classic_https_git_resolutions_carry_no_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "yarn.lock",
        "# yarn lockfile v1\n\n\
         \"https-git@https://github.com/o/https-git.git\":\n\
         \x20 version \"1.0.0\"\n\
         \x20 resolved \"https://github.com/o/https-git.git#0123456789abcdef0123456789abcdef01234567\"\n\
         \x20 integrity sha512-fromgit==\n\n\
         \"codeload@o/codeload\":\n\
         \x20 version \"2.0.0\"\n\
         \x20 resolved \"https://codeload.github.com/o/codeload/tar.gz/0123456789abcdef0123456789abcdef01234567\"\n\
         \x20 integrity sha512-codeload==\n\n\
         registry-pkg@^3.0.0:\n\
         \x20 version \"3.0.0\"\n\
         \x20 resolved \"https://registry.yarnpkg.com/registry-pkg/-/registry-pkg-3.0.0.tgz#dddddddddddddddddddddddddddddddddddddddd\"\n\
         \x20 integrity sha512-registry==\n",
    )
    .await;
    let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    for name in ["https-git", "codeload"] {
        let e = entry(&entries, name);
        assert_eq!(e.resolved, None, "{name}");
        assert_eq!(e.integrity, LockIntegrity::None, "{name}");
    }
    let registry = entry(&entries, "registry-pkg");
    assert_eq!(
        registry.resolved.as_deref(),
        Some("https://registry.yarnpkg.com/registry-pkg/-/registry-pkg-3.0.0.tgz")
    );
    assert_eq!(
        registry.integrity,
        LockIntegrity::Sri("sha512-registry==".into())
    );
}

/// B16: a `file:` tarball or URL fork copy is the user's own artifact,
/// not a registry tarball: its `resolved`, `#sha1` and `integrity` hash
/// something no registry serves, so the entry carries none of them (the
/// old view kept them as registry verifiers). The registry copy beside it
/// keeps both.
#[tokio::test]
async fn yarn_classic_file_tarball_and_url_forks_carry_no_registry_verifiers() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "yarn.lock",
        "# yarn lockfile v1\n\n\
         \"url-fork@https://host.test/fork/url-fork-1.0.0.tgz\":\n\
         \x20 version \"1.0.0\"\n\
         \x20 resolved \"https://host.test/fork/url-fork-1.0.0.tgz#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\
         \x20 integrity sha512-fork==\n\n\
         \"file-fork@file:./vendor/file-fork-2.0.0.tgz\":\n\
         \x20 version \"2.0.0\"\n\
         \x20 resolved \"file:./vendor/file-fork-2.0.0.tgz#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n\
         \x20 integrity sha512-local==\n\n\
         registry-pkg@^3.0.0:\n\
         \x20 version \"3.0.0\"\n\
         \x20 resolved \"https://registry.yarnpkg.com/registry-pkg/-/registry-pkg-3.0.0.tgz#dddddddddddddddddddddddddddddddddddddddd\"\n\
         \x20 integrity sha512-registry==\n",
    )
    .await;
    let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    for name in ["url-fork", "file-fork"] {
        let e = entry(&entries, name);
        assert_eq!(e.resolved, None, "{name}");
        assert_eq!(e.integrity, LockIntegrity::None, "{name}");
    }
    assert_eq!(
        entry(&entries, "registry-pkg").integrity,
        LockIntegrity::Sri("sha512-registry==".into())
    );
}

/// A header-less classic lock (no `# yarn lockfile v1` line, no
/// `__metadata`) is refused by the flavor router; the read-only fallback
/// reads it the way yarn does — as classic — through the one grammar
/// decision, never as berry.
#[tokio::test]
async fn headerless_yarn_classic_lock_is_inventoried_as_classic_by_the_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let headerless = YARN_CLASSIC
        .lines()
        .filter(|l| !l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !headerless.contains("lockfile v1"),
        "fixture drops the header"
    );
    write(tmp.path(), "yarn.lock", &headerless).await;
    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::YarnClassic);
    assert_eq!(
        entry(&entries, "left-pad").integrity,
        LockIntegrity::Sri("sha512-XI5MPz==".into())
    );
}

// ── yarn berry ────────────────────────────────────────────────────────

const YARN_BERRY: &str = "# This file is generated by running \"yarn install\" inside your project.
# Manifest files (package.json) are also used.

__metadata:
  version: 8
  cacheKey: 10c0

\"fixture@workspace:.\":
  version: 0.0.0-use.local
  resolution: \"fixture@workspace:.\"
  languageName: unknown
  linkType: soft

\"left-pad@npm:1.3.0\":
  version: 1.3.0
  resolution: \"left-pad@npm:1.3.0\"
  checksum: 10c0/deadbeefcafe==
  languageName: node
  linkType: hard

\"@scope/pkg@npm:^2.0.0\":
  version: 2.0.0
  resolution: \"@scope/pkg@npm:2.0.0\"
  checksum: 10c0/scopedchecksum==
  languageName: node
  linkType: hard
";

#[tokio::test]
async fn yarn_berry_registry_resolutions_inventory_with_checksums() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "yarn.lock", YARN_BERRY).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::YarnBerry);

    let lp = entry(&entries, "left-pad");
    assert_eq!(lp.version, "1.3.0");
    assert_eq!(
        lp.integrity,
        LockIntegrity::BerryChecksum("10c0/deadbeefcafe==".into())
    );
    assert_eq!(entry(&entries, "@scope/pkg").version, "2.0.0");
    // The workspace root is not a registry package.
    assert!(!entries.iter().any(|e| e.name == "fixture"), "{entries:?}");
}

/// #404: a hosted berry pin — keyed by its tarball descriptor (the
/// `resolutions` pin) or, from an earlier release, under the untouched
/// `npm:` key — is still the registry package, so lock-only discovery keeps
/// inventorying it (and a later hosted scan can re-pin it). A user's own URL
/// dependency whose tarball does not name a package version stays out.
#[tokio::test]
async fn yarn_berry_hosted_tarball_pin_stays_in_the_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let hosted = YARN_BERRY
        .replace(
            "resolution: \"left-pad@npm:1.3.0\"",
            "resolution: \"left-pad@https://patch.socket.dev/patch/npm/left-pad/1.3.0/t/u/left-pad-1.3.0.tgz\"",
        )
        .replace(
            "\"@scope/pkg@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"@scope/pkg@npm:2.0.0\"",
            "\"@scope/pkg@https://patch.socket.dev/patch/npm/@scope/pkg/2.0.0/t/u/pkg-2.0.0.tgz\":\n  \
             version: 2.0.0\n  \
             resolution: \"@scope/pkg@https://patch.socket.dev/patch/npm/@scope/pkg/2.0.0/t/u/pkg-2.0.0.tgz\"",
        )
        + "\n\"own@https://example.test/own-latest.tgz\":\n  version: 1.0.0\n  \
           resolution: \"own@https://example.test/own-latest.tgz\"\n  \
           checksum: 10c0/own==\n  languageName: node\n  linkType: hard\n";
    assert!(hosted.contains("\"@scope/pkg@https://"), "{hosted}");
    write(tmp.path(), "yarn.lock", &hosted).await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::YarnBerry);
    let lp = entry(&entries, "left-pad");
    assert_eq!(lp.version, "1.3.0");
    assert_eq!(
        lp.integrity,
        LockIntegrity::BerryChecksum("10c0/deadbeefcafe==".into())
    );
    assert_eq!(entry(&entries, "@scope/pkg").version, "2.0.0");
    assert!(!entries.iter().any(|e| e.name == "own"), "{entries:?}");
}

/// yarn berry writes a CRLF `yarn.lock` on Windows (a new lockfile gets
/// `os.EOL`), and editors add a BOM: the Windows spellings — header-less
/// too — inventory exactly like the LF lock, with no stray `\r` riding into
/// a checksum pin.
#[tokio::test]
async fn yarn_berry_crlf_and_bom_locks_inventory_like_their_lf_twin() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "yarn.lock", YARN_BERRY).await;
    let (_, lf) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    let headerless = YARN_BERRY.trim_start_matches(|c| c != '_');
    for lock in [
        YARN_BERRY.replace('\n', "\r\n"),
        format!("\u{feff}{}", YARN_BERRY.replace('\n', "\r\n")),
        format!("\u{feff}{}", headerless.replace('\n', "\r\n")),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "yarn.lock", &lock).await;
        let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnBerry, "{lock:?}");
        assert_eq!(sorted_pairs(&entries), sorted_pairs(&lf), "{lock:?}");
        assert_eq!(
            entry(&entries, "left-pad").integrity,
            LockIntegrity::BerryChecksum("10c0/deadbeefcafe==".into()),
            "no stray \\r in the pin: {lock:?}"
        );
    }
}

// ── bun ───────────────────────────────────────────────────────────────

const BUN_LOCK: &str = r#"{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "fixture", "dependencies": { "left-pad": "1.3.0" } },
  },
  "packages": {
    "left-pad": ["left-pad@1.3.0", "", {}, "sha512-XI5MPz=="],
    "@scope/pkg": ["@scope/pkg@2.0.0", "", {}, "sha512-scoped=="],
    "vendored": ["vendored@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/vendored-3.0.0.tgz", {}],
    "linked": ["linked@workspace:packages/linked", {}],
    "consumer": ["consumer@workspace:packages/consumer", { "dependencies": { "left-pad": "1.3.0" } }],
  }
}
"#;

#[tokio::test]
async fn bun_registry_tuples_parse_and_locals_are_skipped() {
    // lockfileVersion 0 (bun 1.1.39–1.1.45 text opt-in), 1 (bun 1.2/1.3),
    // 2 (bun 1.4) and 3 (bun 1.4 with a nested override or a path
    // resolution) share one registry-tuple grammar, so inventory must read
    // all four identically. The workspace entries carry the
    // real v0 spelling — a 2-tuple with the member's deps object
    // (`{}` when dep-less) — and are skipped like every non-registry
    // shape.
    for version in [0u64, 1, 2, 3] {
        let lock = BUN_LOCK.replace(
            "\"lockfileVersion\": 1,",
            &format!("\"lockfileVersion\": {version},"),
        );
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "bun.lock", &lock).await;

        let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
        assert_eq!(flavor, NpmLockFlavor::Bun);

        assert_eq!(
            entry(&entries, "left-pad").integrity,
            LockIntegrity::Sri("sha512-XI5MPz==".into()),
            "lockfileVersion {version}"
        );
        assert_eq!(entry(&entries, "left-pad").resolved, None);
        assert_eq!(entry(&entries, "@scope/pkg").version, "2.0.0");
        for absent in ["vendored", "linked", "consumer"] {
            assert!(
                !entries.iter().any(|e| e.name == absent),
                "lockfileVersion {version}: `{absent}` must be skipped: {entries:?}"
            );
        }
        assert_eq!(entries.len(), 2, "lockfileVersion {version}: {entries:?}");
    }

    // An unsupported lockfileVersion (a future 4) yields no inventory at
    // all — fail closed, same posture as the vendor/redirect gates — and
    // says so: the lock lists packages nobody read, which a scan of a
    // checkout without node_modules must not report as "no packages".
    let lock = BUN_LOCK.replace("\"lockfileVersion\": 1,", "\"lockfileVersion\": 4,");
    assert_ne!(lock, BUN_LOCK, "replacement must hit");
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "bun.lock", &lock).await;
    let refusal = inventory_npm_lock(tmp.path())
        .await
        .expect_err("a lockfileVersion-4 bun.lock must not be inventoried");
    assert_eq!(refusal.code, "bun_lock_unsupported");
    assert!(
        refusal.detail.contains("lockfileVersion 4")
            && refusal.detail.contains("update socket-patch")
            && refusal.detail.contains("NOT read from the lockfile"),
        "{}",
        refusal.detail
    );
    let (entries, unsupported) = inventory_project_diagnosed(tmp.path()).await;
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(
        unsupported.iter().map(|u| u.code).collect::<Vec<_>>(),
        ["bun_lock_unsupported"]
    );

    // A `packages` section out of Bun's emitted shape (a comment line Bun
    // itself accepts) is refused the same way, never read as empty.
    let commented = BUN_LOCK.replace(
        "  \"packages\": {\n",
        "  \"packages\": {\n    // a comment\n",
    );
    assert_ne!(commented, BUN_LOCK, "replacement must hit");
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "bun.lock", &commented).await;
    let refusal = inventory_npm_lock(tmp.path())
        .await
        .expect_err("a bun.lock outside the line grammar must not be inventoried");
    assert_eq!(refusal.code, "bun_lock_unsupported");
    assert!(
        refusal.detail.starts_with("bun.lock: "),
        "{}",
        refusal.detail
    );

    // A lock with no `packages` object at all is an empty project, quietly.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "bun.lock", "{\n  \"lockfileVersion\": 1,\n}\n").await;
    let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert!(entries.is_empty(), "{entries:?}");
}

// ── shared semantics ──────────────────────────────────────────────────

#[tokio::test]
async fn lookup_bridges_percent_encoded_purls() {
    let entries = vec![
        LockfileEntry::npm("@scope/pkg", "2.0.0", None, LockIntegrity::None),
        LockfileEntry::npm("left-pad", "1.3.0", None, LockIntegrity::None),
    ];
    assert!(lookup(&entries, "pkg:npm/%40scope/pkg@2.0.0").is_some());
    assert!(lookup(&entries, "pkg:npm/@scope/pkg@2.0.0").is_some());
    assert!(lookup(&entries, "pkg:npm/left-pad@1.3.0?artifact_id=x").is_some());
    assert!(lookup(&entries, "pkg:npm/left-pad@9.9.9").is_none());
    assert!(lookup(&entries, "pkg:pypi/left-pad@1.3.0").is_none());
}

#[tokio::test]
async fn dedup_prefers_integrity_bearing_instance() {
    let raw = vec![
        LockfileEntry::npm("dup", "1.0.0", None, LockIntegrity::None),
        LockfileEntry::npm(
            "dup",
            "1.0.0",
            None,
            LockIntegrity::Sri("sha512-x==".into()),
        ),
        LockfileEntry::npm("dup", "1.0.0", None, LockIntegrity::None),
    ];
    let out = finalize_npm(raw);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].integrity, LockIntegrity::Sri("sha512-x==".into()));
}

#[tokio::test]
async fn cargo_lock_inventories_crates_io_entries() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "Cargo.lock",
        r#"# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "fixture"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ddc6f9cc94d67c0e21aaf7eda3a010fd3af78ebf6e096aa6e2e13c79749cce4f"

[[package]]
name = "git-dep"
version = "0.5.0"
source = "git+https://github.com/x/git-dep?rev=abc#abc"

[[package]]
name = "sparse-crate"
version = "2.0.0"
source = "sparse+https://index.crates.io/"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#,
    )
    .await;

    let entries = inventory_cargo_lock(tmp.path()).await.unwrap();
    let serde_entry = entry(&entries, "serde");
    assert_eq!(serde_entry.version, "1.0.200");
    assert_eq!(serde_entry.purl, "pkg:cargo/serde@1.0.200");
    assert_eq!(
        serde_entry.integrity,
        LockIntegrity::Sha256Hex(
            "ddc6f9cc94d67c0e21aaf7eda3a010fd3af78ebf6e096aa6e2e13c79749cce4f".into()
        )
    );
    assert!(matches!(
        entry(&entries, "sparse-crate").integrity,
        LockIntegrity::Sha256Hex(_)
    ));
    // Workspace member (no source) excluded; git source unverifiable.
    assert!(!entries.iter().any(|e| e.name == "fixture"));
    assert_eq!(entry(&entries, "git-dep").integrity, LockIntegrity::None);
}

/// A sourced entry carrying a Socket tag (hand-edited / foreign: vendoring
/// writes tagged entries SOURCELESS, which are skipped) is listed under its
/// purl version with no verifier; the sourceless tagged copy is not listed.
#[tokio::test]
async fn cargo_lock_strips_a_socket_tag_and_drops_its_verifier() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "Cargo.lock",
        r#"version = 4

[[package]]
name = "cfg-if"
version = "1.0.4+socket.9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ddc6f9cc94d67c0e21aaf7eda3a010fd3af78ebf6e096aa6e2e13c79749cce4f"

[[package]]
name = "zstd-sys"
version = "2.0.1+zstd.1.5.2.socket.9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f"

[[package]]
name = "keep-meta"
version = "2.0.1+zstd.1.5.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#,
    )
    .await;
    let entries = inventory_cargo_lock(tmp.path()).await.unwrap();
    let cfg_if = entry(&entries, "cfg-if");
    assert_eq!(cfg_if.version, "1.0.4");
    assert_eq!(cfg_if.purl, "pkg:cargo/cfg-if@1.0.4");
    assert_eq!(cfg_if.integrity, LockIntegrity::None);
    assert!(!entries.iter().any(|e| e.name == "zstd-sys"), "{entries:?}");
    let meta = entry(&entries, "keep-meta");
    assert_eq!(
        meta.version, "2.0.1+zstd.1.5.2",
        "non-Socket build metadata stays"
    );
    assert!(matches!(meta.integrity, LockIntegrity::Sha256Hex(_)));
}

#[tokio::test]
async fn go_sum_inventories_module_zip_lines() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "go.sum",
        "github.com/gin-gonic/gin v1.9.1 h1:4idEAncQnU5cB7BeOkPtxjfCSye0AAm1R0RVIqJ+Jmg=\n\
             github.com/gin-gonic/gin v1.9.1/go.mod h1:hPrL7YrpYKXt5YId3A/Tnip5kqbEAP+KLuI3SUcPTeU=\n\
             golang.org/x/text v0.14.0 h1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ=\n",
    )
    .await;

    let entries = inventory_go_sum(tmp.path()).await.unwrap();
    assert_eq!(entries.len(), 2, "the /go.mod line is skipped: {entries:?}");
    let gin = entry(&entries, "github.com/gin-gonic/gin");
    assert_eq!(gin.version, "v1.9.1");
    assert_eq!(gin.purl, "pkg:golang/github.com/gin-gonic/gin@v1.9.1");
    assert_eq!(
        gin.integrity,
        LockIntegrity::GoH1("h1:4idEAncQnU5cB7BeOkPtxjfCSye0AAm1R0RVIqJ+Jmg=".into())
    );
}

#[tokio::test]
async fn lookup_matches_cargo_and_golang_purls() {
    let entries = vec![
        LockfileEntry {
            ecosystem: "cargo",
            source_kind: SourceKind::Unspecified,
            pnpm_env: false,
            name: "serde".into(),
            version: "1.0.200".into(),
            purl: "pkg:cargo/serde@1.0.200".into(),
            resolved: None,
            integrity: LockIntegrity::None,
        },
        LockfileEntry {
            ecosystem: "golang",
            source_kind: SourceKind::Unspecified,
            pnpm_env: false,
            name: "github.com/x/y".into(),
            version: "v1.0.0".into(),
            purl: "pkg:golang/github.com/x/y@v1.0.0".into(),
            resolved: None,
            integrity: LockIntegrity::None,
        },
    ];
    assert!(lookup(&entries, "pkg:cargo/serde@1.0.200").is_some());
    assert!(lookup(&entries, "pkg:golang/github.com/x/y@v1.0.0").is_some());
    assert!(lookup(&entries, "pkg:cargo/serde@9.9.9").is_none());
    assert!(
        lookup(&entries, "pkg:npm/serde@1.0.200").is_none(),
        "ecosystem tags must match, not just name@version"
    );
}

#[tokio::test]
async fn composer_lock_inventories_dist_entries() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "composer.lock",
        r#"{
  "packages": [
    {
      "name": "Monolog/Monolog",
      "version": "v3.5.0",
      "dist": {
        "type": "zip",
        "url": "https://api.github.com/repos/Seldaek/monolog/zipball/abc",
        "shasum": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      }
    },
    {
      "name": "vendored/pkg",
      "version": "1.0.0",
      "dist": { "type": "path", "url": ".socket/vendor/composer/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/vendored/pkg@1.0.0" }
    }
  ],
  "packages-dev": [
    {
      "name": "symfony/console",
      "version": "v6.4.1",
      "dist": { "type": "zip", "url": "https://example.com/console.zip", "shasum": "" }
    }
  ]
}"#,
    )
    .await;

    let entries = inventory_composer_lock(tmp.path()).await.unwrap();
    let monolog = entry(&entries, "monolog/monolog");
    assert_eq!(
        monolog.version, "3.5.0",
        "leading v dropped, name lowercased"
    );
    assert_eq!(monolog.purl, "pkg:composer/monolog/monolog@3.5.0");
    assert!(matches!(monolog.integrity, LockIntegrity::Sha1Hex(_)));
    assert!(monolog.resolved.as_deref().unwrap().contains("zipball"));
    // Empty shasum → discovery-only; path dist (ours) excluded.
    assert_eq!(
        entry(&entries, "symfony/console").integrity,
        LockIntegrity::None
    );
    assert!(!entries.iter().any(|e| e.name == "vendored/pkg"));
}

#[tokio::test]
async fn gemfile_lock_inventories_specs_and_checksums() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "Gemfile.lock",
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.1.0)\n      \
             actionpack (= 7.1.0)\n    rack (3.0.8)\n    nokogiri (1.16.5-arm64-darwin)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails\n\nCHECKSUMS\n  \
             rails (7.1.0) sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\n\
             BUNDLED WITH\n   2.6.0\n",
    )
    .await;

    let entries = inventory_gemfile_lock(tmp.path()).await.unwrap();
    let rails = entry(&entries, "rails");
    assert_eq!(rails.version, "7.1.0");
    assert_eq!(rails.purl, "pkg:gem/rails@7.1.0");
    assert!(matches!(rails.integrity, LockIntegrity::Sha256Hex(_)));
    assert_eq!(
        rails.resolved.as_deref(),
        Some("https://rubygems.org/downloads/rails-7.1.0.gem")
    );
    // No CHECKSUMS entry → discovery-only; platform gem skipped;
    // dependency range lines never parse as specs.
    assert_eq!(entry(&entries, "rack").integrity, LockIntegrity::None);
    assert!(!entries.iter().any(|e| e.name == "nokogiri"));
    assert!(!entries.iter().any(|e| e.name == "actionpack"));
}

/// Multi-source lock (two GEM sections, the exact shape bundler 4.0.15
/// writes for a Gemfile `source … do` block — fixture mirrors a real
/// `bundle lock --add-checksums` run): each spec must resolve against
/// its OWN section's remote, never the first remote in the file.
#[tokio::test]
async fn gemfile_lock_multi_source_resolves_each_spec_against_its_own_remote() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "Gemfile.lock",
        &format!(
            "GEM\n  remote: https://gems.corp.example/\n  specs:\n    private-gem (1.0.0)\n\n\
                 GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.2.6)\n\n\
                 PLATFORMS\n  ruby\n\nDEPENDENCIES\n  private-gem (= 1.0.0)!\n  rack (= 3.2.6)\n\n\
                 CHECKSUMS\n  private-gem (1.0.0) sha256={}\n  rack (3.2.6) sha256={}\n\n\
                 BUNDLED WITH\n   4.0.15\n",
            "a".repeat(64),
            "b".repeat(64),
        ),
    )
    .await;

    let entries = inventory_gemfile_lock(tmp.path()).await.unwrap();
    assert_eq!(
        entry(&entries, "private-gem").resolved.as_deref(),
        Some("https://gems.corp.example/downloads/private-gem-1.0.0.gem"),
        "first section's spec resolves against its own remote"
    );
    assert_eq!(
        entry(&entries, "rack").resolved.as_deref(),
        Some("https://rubygems.org/downloads/rack-3.2.6.gem"),
        "second section's spec must NOT inherit the first section's remote"
    );
    // Both keep their CHECKSUMS integrity.
    assert_eq!(
        entry(&entries, "rack").integrity,
        LockIntegrity::Sha256Hex("b".repeat(64))
    );
}

/// A GEM section with SEVERAL `remote:` lines is a legacy bundler 1.x
/// multisource lock (bundler ≥ 2 hard-errors on multiple global
/// sources — verified against 4.0.15): per-spec origin is ambiguous,
/// so its specs stay discovery-only — no guessed download URL, which
/// would leak private gem names to the public registry.
#[tokio::test]
async fn gemfile_lock_legacy_multi_remote_section_is_discovery_only() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "Gemfile.lock",
        &format!(
            "GEM\n  remote: https://rubygems.org/\n  remote: https://gems.corp.example/\n  \
                 specs:\n    rack (3.0.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\n\
                 CHECKSUMS\n  rack (3.0.8) sha256={}\n",
            "c".repeat(64),
        ),
    )
    .await;

    let entries = inventory_gemfile_lock(tmp.path()).await.unwrap();
    let rack = entry(&entries, "rack");
    assert_eq!(
        rack.resolved, None,
        "ambiguous origin must never guess a remote: {rack:?}"
    );
    // Discovery + integrity survive; only the URL is withheld.
    assert_eq!(rack.purl, "pkg:gem/rack@3.0.8");
    assert_eq!(rack.integrity, LockIntegrity::Sha256Hex("c".repeat(64)));
}

/// A one-gem `GEM` lock on `remote` locking `rack (version)`.
fn rack_lock(remote: &str, version: &str) -> String {
    format!(
        "GEM\n  remote: {remote}\n  specs:\n    rack ({version})\n\n\
         PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= {version})\n\n\
         BUNDLED WITH\n   2.6.9\n"
    )
}

fn gem_purls(entries: &[LockfileEntry]) -> Vec<String> {
    let mut out: Vec<String> = entries
        .iter()
        .filter(|e| e.purl.starts_with("pkg:gem/"))
        .map(|e| e.purl.clone())
        .collect();
    out.sort();
    out
}

/// #736: bundler loads `gems.rb` + `gems.locked` when the root holds a
/// `gems.rb` (and nothing configures `BUNDLE_GEMFILE`), so the inventory
/// reads `gems.locked`. A leftover `Gemfile.lock` beside it is a lock
/// bundler ignores and must not stand in for it.
#[tokio::test]
async fn gem_inventory_reads_the_lock_bundler_loads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "gems.rb",
        "source \"https://rubygems.org\"\ngem \"rack\", \"2.2.8\"\n",
    )
    .await;
    write(
        root,
        "gems.locked",
        &rack_lock("https://rubygems.org/", "2.2.8"),
    )
    .await;
    assert_eq!(
        gem_purls(&inventory_project(root).await),
        vec!["pkg:gem/rack@2.2.8"],
        "a gems.rb project's gems.locked is inventoried"
    );

    // The stale twin from before the project moved to gems.rb.
    write(
        root,
        "Gemfile.lock",
        &rack_lock("https://rubygems.org/", "2.0.0"),
    )
    .await;
    assert_eq!(
        gem_purls(&inventory_project(root).await),
        vec!["pkg:gem/rack@2.2.8"],
        "the ignored Gemfile.lock is not read"
    );
    assert_eq!(
        gem_purls(&inventory_project_every_lock(root).await),
        vec!["pkg:gem/rack@2.2.8"],
        "nor by the every-instance view"
    );

    // `bundle config set --local gemfile Gemfile` beside the gems.rb:
    // bundler now loads Gemfile + Gemfile.lock.
    write(
        root,
        "Gemfile",
        "source \"https://rubygems.org\"\ngem \"rack\"\n",
    )
    .await;
    tokio::fs::create_dir_all(root.join(".bundle"))
        .await
        .unwrap();
    write(root, ".bundle/config", "---\nBUNDLE_GEMFILE: \"Gemfile\"\n").await;
    assert_eq!(
        gem_purls(&inventory_project(root).await),
        vec!["pkg:gem/rack@2.0.0"],
        "BUNDLE_GEMFILE in the app config selects Gemfile.lock"
    );

    // A BUNDLE_GEMFILE naming some other manifest: neither root lock is
    // what bundler reads.
    write(
        root,
        ".bundle/config",
        "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n",
    )
    .await;
    assert_eq!(
        gem_purls(&inventory_project(root).await),
        Vec::<String>::new()
    );
}

/// #736: without a `gems.rb`, bundler loads `Gemfile` + `Gemfile.lock`; a
/// stray `gems.locked` is not read.
#[tokio::test]
async fn gem_inventory_ignores_gems_locked_without_gems_rb() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "Gemfile.lock",
        &rack_lock("https://rubygems.org/", "2.0.0"),
    )
    .await;
    write(
        root,
        "gems.locked",
        &rack_lock("https://rubygems.org/", "2.2.8"),
    )
    .await;
    assert_eq!(
        gem_purls(&inventory_project(root).await),
        vec!["pkg:gem/rack@2.0.0"]
    );
}

/// #736: the in-memory view (the hosted engine's) picks the same lock: a
/// `gems.rb` selects `gems.locked`, and its own `.bundle/config` can
/// select `Gemfile.lock` instead.
#[tokio::test]
async fn gem_inventory_memory_view_reads_the_lock_bundler_loads() {
    let mut project = MemoryProject::new();
    project.insert_text("gems.rb", "gem \"rack\"\n");
    project.insert_text("gems.locked", rack_lock("https://rubygems.org/", "2.2.8"));
    project.insert_text("Gemfile.lock", rack_lock("https://rubygems.org/", "2.0.0"));
    let (entries, _) = inventory_project_diagnosed_in(&ProjectView::Memory(&project)).await;
    assert_eq!(gem_purls(&entries), vec!["pkg:gem/rack@2.2.8"]);

    project.insert_text("Gemfile", "gem \"rack\"\n");
    project.insert_text(".bundle/config", "---\nBUNDLE_GEMFILE: \"Gemfile\"\n");
    let (entries, _) = inventory_project_diagnosed_in(&ProjectView::Memory(&project)).await;
    assert_eq!(gem_purls(&entries), vec!["pkg:gem/rack@2.0.0"]);
}

/// #749 / #751: a gem project whose lock bundler loads is none
/// socket-patch reads (a custom `BUNDLE_LOCKFILE`, an unsupported
/// `BUNDLE_GEMFILE`, a `Gemfile` + `gems.rb` twin)
/// yields no gem entries AND a `gem_lock_unsupported` diagnosis, so a
/// lockfile-only scan says the gems were not scanned instead of reporting
/// none. Supported layouts, and projects without gem files, stay quiet.
#[tokio::test]
async fn gem_inventory_diagnoses_a_lock_it_cannot_read() {
    let diagnosed = |project: &MemoryProject| {
        let project = project.clone();
        async move {
            let (entries, unsupported) =
                inventory_project_diagnosed_in(&ProjectView::Memory(&project)).await;
            let codes: Vec<&str> = unsupported.iter().map(|d| d.code).collect();
            let detail = unsupported
                .iter()
                .find(|d| d.code == "gem_lock_unsupported")
                .map(|d| d.detail.clone());
            (gem_purls(&entries), codes, detail)
        }
    };
    let lock =
        |bundled: &str| rack_lock("https://rubygems.org/", "2.2.8").replace("2.6.9", bundled);

    let mut custom = MemoryProject::new();
    custom.insert_text("Gemfile", "gem \"rack\"\n");
    custom.insert_text("Gemfile.lock", lock("2.6.2"));
    custom.insert_text("custom.lock", lock("2.6.2"));
    custom.insert_text(".bundle/config", "---\nBUNDLE_LOCKFILE: \"custom.lock\"\n");
    let (purls, codes, detail) = diagnosed(&custom).await;
    assert!(purls.is_empty(), "{purls:?}");
    assert_eq!(codes, vec!["gem_lock_unsupported"]);
    let detail = detail.unwrap();
    assert!(
        detail.contains("NOT scanned") && detail.contains("custom.lock"),
        "{detail}"
    );

    let mut gemfile = MemoryProject::new();
    gemfile.insert_text("Gemfile.lock", lock("2.6.2"));
    gemfile.insert_text(".bundle/config", "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n");
    let (purls, codes, _) = diagnosed(&gemfile).await;
    assert!(purls.is_empty(), "{purls:?}");
    assert_eq!(codes, vec!["gem_lock_unsupported"]);

    let mut twin = MemoryProject::new();
    twin.insert_text("Gemfile", "gem \"rack\"\n");
    twin.insert_text("gems.rb", "gem \"rack\"\n");
    twin.insert_text("Gemfile.lock", lock("1.17.3"));
    twin.insert_text("gems.locked", lock("2.6.2"));
    let (purls, codes, detail) = diagnosed(&twin).await;
    assert!(purls.is_empty(), "{purls:?}");
    assert_eq!(codes, vec!["gem_lock_unsupported"]);
    assert!(detail.unwrap().contains("gems.rb"));
    // Locks that agree on the major still leave the installing bundler
    // unknown: a twin is never read.
    let mut bundler1 = twin.clone();
    bundler1.insert_text("gems.locked", lock("1.17.3"));
    let (purls, codes, _) = diagnosed(&bundler1).await;
    assert!(purls.is_empty(), "{purls:?}");
    assert_eq!(codes, vec!["gem_lock_unsupported"]);

    // A symlinked spelling (a git mode-120000 entry, whose target the
    // memory view doesn't carry) may still be a file to bundler, so the
    // twin stays unread (security review on #768).
    for linked in ["gems.rb", "Gemfile"] {
        let mut symlinked = twin.clone();
        symlinked.insert(linked, MemoryEntry::Symlink);
        let (purls, codes, _) = diagnosed(&symlinked).await;
        assert!(purls.is_empty(), "{linked}: {purls:?}");
        assert_eq!(codes, vec!["gem_lock_unsupported"], "{linked}");
    }

    // Supported layouts: entries, no diagnosis.
    let mut plain = MemoryProject::new();
    plain.insert_text("Gemfile", "gem \"rack\"\n");
    plain.insert_text("Gemfile.lock", lock("2.6.2"));
    let (purls, codes, _) = diagnosed(&plain).await;
    assert_eq!(purls, vec!["pkg:gem/rack@2.2.8"]);
    assert!(codes.is_empty(), "{codes:?}");

    // No gem files: a stray bundler setting is not a gem project.
    let mut npm = MemoryProject::new();
    npm.insert_text(".bundle/config", "---\nBUNDLE_LOCKFILE: \"custom.lock\"\n");
    let (_, codes, _) = diagnosed(&npm).await;
    assert!(codes.is_empty(), "{codes:?}");
}

/// #736: ledger recovery's GEM remote set comes from the lock bundler
/// loads too, never from an ignored twin's sources.
#[tokio::test]
async fn gem_remotes_reads_the_lock_bundler_loads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root, "gems.rb", "gem \"rack\"\n").await;
    write(
        root,
        "gems.locked",
        &rack_lock("https://gems.example.com/", "2.2.8"),
    )
    .await;
    write(
        root,
        "Gemfile.lock",
        &rack_lock("https://rubygems.org/", "2.0.0"),
    )
    .await;
    assert_eq!(
        gem_remotes(root).await,
        vec!["https://gems.example.com".to_string()]
    );
}

#[tokio::test]
async fn inventories_script_and_pylock_files_without_installed_packages() {
    let tmp = tempfile::tempdir().unwrap();
    let sha = "a".repeat(64);
    write(tmp.path(), "example.py.lock", &format!("version=1\n[[package]]\nname='alpha'\nversion='1'\nsource={{registry='https://pypi.org/simple'}}\nwheels=[{{url='https://pypi.org/alpha-1-py3-none-any.whl',hash='sha256:{sha}'}}]\n")).await;
    write(tmp.path(), "pylock.dev.toml", &format!("lock-version='1.0'\n[[packages]]\nname='bravo'\nversion='2'\narchive={{url='https://pypi.org/bravo-2-py3-none-any.whl',hashes={{sha256='{sha}'}}}}\n[[packages]]\nname='local'\nversion='1'\narchive={{path='.socket/vendor/pypi/uuid/local-1-py3-none-any.whl',hashes={{sha256='{sha}'}}}}\n")).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entry(&entries, "alpha").integrity,
        LockIntegrity::Sha256Hex(sha.clone())
    );
    assert_eq!(
        entry(&entries, "bravo").integrity,
        LockIntegrity::Sha256Hex(sha)
    );
    assert!(!entries.iter().any(|entry| entry.name == "local"));
}

#[test]
fn legacy_and_pep751_archive_hashes_stay_with_their_own_wheels() {
    let sha = "b".repeat(64);
    let legacy = format!("version=1\n[[distribution]]\nname='alpha'\nversion='1'\nsource='registry+https://pypi.org/simple'\n[[distribution.wheel]]\nurl='https://pypi.org/alpha-1-py3-none-any.whl'\nhash='sha256:{sha}'\n");
    assert_eq!(
        python_lock_inventory(&legacy).unwrap()[0].integrity,
        LockIntegrity::Sha256Hex(sha.clone())
    );
    let lock = format!("lock-version='1.0'\n[[packages]]\nname='alpha'\nversion='1'\nwheels=[{{url='https://pypi.org/alpha-1-py3-none-any.whl'}},{{url='https://pypi.org/alpha-1-cp312-cp312-macosx.whl',hashes={{sha256='{sha}'}}}}]\n");
    let entries = python_lock_inventory(&lock).unwrap();
    assert_eq!(entries[0].integrity, LockIntegrity::None);
    assert_eq!(entries[0].resolved, None);
    assert!(python_lock_inventory("version=2\n[[package]]\nname='x'\nversion='1'").is_none());
}

#[tokio::test]
async fn uv_lock_inventories_pure_wheels() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "uv.lock",
        r#"version = 1

[[package]]
name = "Requests"
version = "2.28.0"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/aa/requests-2.28.0-py3-none-any.whl", hash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
]

[[package]]
name = "native-only"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/bb/native_only-1.0.0-cp312-macosx.whl", hash = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
]

[[package]]
name = "local-proj"
version = "0.0.1"
source = { editable = "." }
"#,
    )
    .await;

    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    let requests = entry(&entries, "requests");
    assert_eq!(requests.purl, "pkg:pypi/requests@2.28.0", "PEP 503 name");
    assert!(matches!(requests.integrity, LockIntegrity::Sha256Hex(_)));
    assert!(requests
        .resolved
        .as_deref()
        .unwrap()
        .ends_with("py3-none-any.whl"));
    // Platform-only wheels → discovery-only; editable sources excluded.
    assert_eq!(
        entry(&entries, "native-only").integrity,
        LockIntegrity::None
    );
    assert!(!entries.iter().any(|e| e.name == "local-proj"));
}

#[tokio::test]
async fn uv_lock_one_line_wheels_array_pairs_the_pure_wheel_with_its_own_hash() {
    // A one-line `wheels = […]` array (valid TOML — hand-maintained or
    // formatter-collapsed locks) listing a platform wheel BEFORE the
    // pure one: the entry must carry the pure wheel's url+hash, never
    // the first url/hash on the line.
    let tmp = tempfile::tempdir().unwrap();
    let platform_sha = "a".repeat(64);
    let pure_sha = "b".repeat(64);
    write(
        tmp.path(),
        "uv.lock",
        &format!(
            "version = 1\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n\
                 source = {{ registry = \"https://pypi.org/simple\" }}\n\
                 wheels = [{{ url = \"https://files.pythonhosted.org/packages/aa/six-1.16.0-cp312-cp312-macosx_11_0_arm64.whl\", hash = \"sha256:{platform_sha}\" }}, {{ url = \"https://files.pythonhosted.org/packages/bb/six-1.16.0-py2.py3-none-any.whl\", hash = \"sha256:{pure_sha}\" }}]\n"
        ),
    )
    .await;

    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    let six = entry(&entries, "six");
    assert!(
        six.resolved.as_deref().unwrap().ends_with("-none-any.whl"),
        "the platform wheel must never be resolved as pure: {six:?}"
    );
    assert_eq!(six.integrity, LockIntegrity::Sha256Hex(pure_sha));
}

#[tokio::test]
async fn poetry_and_requirements_are_discovery_only() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "poetry.lock",
        "[[package]]\nname = \"Flask_Login\"\nversion = \"0.6.3\"\n\n[metadata]\nlock-version = \"2.0\"\n",
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    let fl = entry(&entries, "flask-login");
    assert_eq!(fl.purl, "pkg:pypi/flask-login@0.6.3");
    assert_eq!(fl.integrity, LockIntegrity::None);

    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "requirements.txt",
        "# pinned\nrequests[security]==2.28.0 --hash=sha256:abc \\\n    --hash=sha256:def\nflask>=2.0\n-e .\n",
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].purl, "pkg:pypi/requests@2.28.0");
}

/// Pipfile.lock: every category is read, registry pins carry the lock's
/// digest SET (lowercased), non-registry sources / range pins / a user's
/// file references are skipped while our own vendored reference stays
/// discoverable, the same package in two categories yields one entry,
/// requirements.txt is read alongside it, and a parseable uv.lock
/// outranks both.
#[tokio::test]
async fn pipfile_lock_inventory_reads_every_category_with_its_digest_set() {
    let wheel = "a".repeat(64);
    let sdist = "B".repeat(64);
    let lock = format!(
        r#"{{
    "_meta": {{"hash": {{"sha256": "x"}}, "pipfile-spec": 6, "requires": {{}}, "sources": []}},
    "default": {{
        "URLlib3": {{"hashes": ["sha256:{wheel}", "sha256:{sdist}"], "index": "pypi", "version": "==1.26.18", "markers": "python_version < '4'"}},
        "requests": {{"git": "https://example.org/requests", "ref": "abc", "version": "==2.31.0"}},
        "loose": {{"version": "*"}},
        "wired": {{"file": "./.socket/vendor/pypi/00000000-0000-4000-8000-000000000000/wired-1.0-py3-none-any.whl", "hashes": ["sha256:{wheel}"]}}
    }},
    "develop": {{
        "Six": {{"hashes": ["sha256:{sdist}"], "version": "==1.16.0"}}
    }},
    "tests": {{
        "urllib3": {{"hashes": ["sha256:{wheel}"], "version": "==1.26.18"}}
    }}
}}
"#
    );
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "Pipfile.lock", &lock).await;
    write(tmp.path(), "requirements.txt", "flask==3.0.0\n").await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    let mut names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    // requirements.txt is read alongside the Pipfile.lock, not hidden by
    // it; our own vendored reference stays discoverable (discovery-only).
    assert_eq!(
        names,
        vec!["flask", "six", "urllib3", "wired"],
        "{entries:?}"
    );
    assert_eq!(entry(&entries, "wired").integrity, LockIntegrity::None);
    assert_eq!(entry(&entries, "wired").purl, "pkg:pypi/wired@1.0");
    let urllib3 = entry(&entries, "urllib3");
    assert_eq!(urllib3.purl, "pkg:pypi/urllib3@1.26.18");
    assert_eq!(urllib3.resolved, None);
    assert_eq!(
        urllib3.integrity,
        LockIntegrity::Sha256AnyOf(vec![wheel.clone(), sdist.to_ascii_lowercase()]),
        "every recorded digest, lowercased, first category wins"
    );
    assert_eq!(
        entry(&entries, "six").integrity,
        LockIntegrity::Sha256AnyOf(vec![sdist.to_ascii_lowercase()])
    );

    // A parseable uv.lock stays the exclusive inventory.
    write(
        tmp.path(),
        "uv.lock",
        "version = 1\n\n[[package]]\nname = \"other\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert!(entries.iter().all(|e| e.name == "other"), "{entries:?}");

    // Unparseable lock → nothing from it, requirements.txt read instead.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "Pipfile.lock", "{ not json").await;
    write(tmp.path(), "requirements.txt", "flask==3.0.0\n").await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "flask");

    // No hashes at all → discovery-only entry.
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "Pipfile.lock",
        r#"{"_meta": {"pipfile-spec": 6}, "default": {"urllib3": {"version": "==1.26.18"}}}"#,
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(entry(&entries, "urllib3").integrity, LockIntegrity::None);
}

/// One hosted pypi url grammar (`hosted_artifact_url`, the one lockfile
/// discovery reads): a hosted SDIST, an `http://` configured origin and a
/// path-prefixed origin are Socket references too, so the package stays
/// discoverable instead of vanishing from the inventory.
#[tokio::test]
async fn pipfile_lock_inventory_reads_hosted_refs_with_the_shared_url_grammar() {
    let uuid = "7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
    let tmp = tempfile::tempdir().unwrap();
    let lock = serde_json::json!({
        "_meta": {"pipfile-spec": 6, "sources": []},
        "default": {
            "six": {"file": format!("https://patch.socket.dev/patch/pypi/six/1.16.0/g/{uuid}/six-1.16.0.tar.gz")},
            "idna": {"file": format!("http://127.0.0.1:4545/patch/pypi/idna/3.7/g/{uuid}/idna-3.7-py3-none-any.whl")},
            "attrs": {"file": format!("https://patches.example/prefix/patch/pypi/attrs/23.1.0/g/{uuid}/attrs-23.1.0-py3-none-any.whl#sha256=00")},
            "user": {"file": "https://example.org/wheels/user-1.0-py3-none-any.whl"},
            "bad": {"file": format!("https://patch.socket.dev/patch/pypi/bad/1.0/g/{uuid}/other-2.0-py3-none-any.whl")},
        }
    });
    write(tmp.path(), "Pipfile.lock", &lock.to_string()).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("attrs".into(), "23.1.0".into()),
            ("idna".into(), "3.7".into()),
            ("six".into(), "1.16.0".into()),
        ],
        "a user's own url and a url whose artifact disagrees with its coordinates are not ours"
    );
    assert!(entries.iter().all(|e| e.integrity == LockIntegrity::None));
}

/// A vendored server sdist is Socket's own reference too: a lock-only
/// re-scan keeps the package it replaces.
#[tokio::test]
async fn pipfile_lock_inventory_keeps_a_vendored_sdist_reference() {
    let rel = "./.socket/vendor/pypi/00000000-0000-4000-8000-000000000000";
    assert_eq!(
        socket_reference_coords(&format!("{rel}/python-dateutil-2.8.2.tar.gz")),
        Some(("python-dateutil".into(), "2.8.2".into()))
    );
    let lock = serde_json::json!({
        "_meta": {"pipfile-spec": 6, "sources": []},
        "default": {
            "Six": {"file": format!("{rel}/six-1.16.0.tar.gz"), "hashes": ["sha256:dd"]},
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "Pipfile.lock", &lock.to_string()).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![("six".into(), "1.16.0".into())],
        "{entries:?}"
    );
    assert_eq!(entry(&entries, "six").integrity, LockIntegrity::None);
}

/// Socket's own references in a Pipfile.lock (a hosted URL, a vendored
/// path) keep the package discoverable on a lock-only re-scan; a lock
/// whose sources are private indexes only never carries a fetchable
/// digest set (no pypi.org lookups for it).
#[tokio::test]
async fn pipfile_lock_inventory_keeps_socket_references_discoverable_and_respects_private_indexes()
{
    let hosted = r#"{"_meta": {"pipfile-spec": 6, "sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]},
"default": {
 "urllib3": {"file": "https://patch.socket.dev/patch/pypi/urllib3/1.26.18/grant/e828efa5-5c6d-43f3-9909-03f5ac232b98/urllib3-1.26.18-py2.py3-none-any.whl#sha256=cc", "hashes": ["sha256:cc"], "markers": "x"},
 "Six": {"file": "./.socket/vendor/pypi/00000000-0000-4000-8000-000000000000/six-1.16.0-py2.py3-none-any.whl", "hashes": ["sha256:dd"]},
 "fork": {"file": "./forks/fork-1.0-py3-none-any.whl"},
 "requests": {"version": "==2.31.0", "hashes": ["sha256:%s"]}
}}"#.replace("%s", &"a".repeat(64));
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "Pipfile.lock", &hosted).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    let mut names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["requests", "six", "urllib3"], "{entries:?}");
    assert_eq!(entry(&entries, "urllib3").purl, "pkg:pypi/urllib3@1.26.18");
    assert_eq!(
        entry(&entries, "urllib3").integrity,
        LockIntegrity::None,
        "a hosted reference is discovery-only"
    );
    assert_eq!(entry(&entries, "six").purl, "pkg:pypi/six@1.16.0");
    assert_eq!(entry(&entries, "six").integrity, LockIntegrity::None);
    assert!(matches!(
        entry(&entries, "requests").integrity,
        LockIntegrity::Sha256AnyOf(_)
    ));

    // Private index only → the registry pin is discovery-only.
    let private = hosted.replace(
        "https://pypi.org/simple",
        "https://pypi.internal.example/simple",
    );
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "Pipfile.lock", &private).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        entry(&entries, "requests").integrity,
        LockIntegrity::None,
        "no pypi.org lookup for a private-index lock"
    );
    // A mirror listed next to PyPI keeps the digest set.
    let mixed = hosted.replace(r#"[{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]"#, r#"[{"name": "mirror", "url": "https://mirror.example/simple", "verify_ssl": true}, {"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}]"#);
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "Pipfile.lock", &mixed).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert!(matches!(
        entry(&entries, "requests").integrity,
        LockIntegrity::Sha256AnyOf(_)
    ));
    assert!(is_public_pypi_url("https://user:tok@pypi.org/simple"));
    assert!(!is_public_pypi_url("https://pypi.org.evil.example/simple"));
    assert_eq!(
        socket_reference_coords("./forks/fork-1.0-py3-none-any.whl"),
        None
    );
    assert_eq!(
        socket_reference_coords("https://example.org/patch/pypi/a/1/g/u/a-1-py3-none-any.whl"),
        Some(("a".into(), "1".into()))
    );
    assert_eq!(
        socket_reference_coords("https://h/pre/patch/pypi/My.Pkg/1/g/u/my_pkg-1.tar.gz"),
        Some(("my-pkg".into(), "1".into()))
    );
    assert_eq!(
        socket_reference_coords("https://h/patch/pypi/a/1/g/u/b-1-py3-none-any.whl"),
        None,
        "coordinates disagreeing with the artifact"
    );
    assert_eq!(
        socket_reference_coords("https://h/wheels/a-1-py3-none-any.whl"),
        None,
        "no patch-server tail"
    );
}

/// A lock that lists a pure-Python wheel carries its sha256 (lock 2.x
/// `files`, lock 1.x `[metadata.files]`), so a lock-only checkout can
/// vendor like uv does; platform wheels only, or 0.12's bare
/// `[metadata.hashes]`, stay discovery-only.
#[tokio::test]
async fn poetry_lock_carries_the_pure_wheel_sha256_when_listed() {
    let sha = "34b97092d7e0a3a8cf7cd10e386f401b3737364026c45e622aa02903dffe0f07";
    let lock2 = format!(
        "[[package]]\nname = \"urllib3\"\nversion = \"1.26.18\"\nfiles = [\n    {{file = \"urllib3-1.26.18.tar.gz\", hash = \"sha256:{}\"}},\n    {{file = \"urllib3-1.26.18-py2.py3-none-any.whl\", hash = \"sha256:{sha}\"}},\n]\n\n[[package]]\nname = \"numpy\"\nversion = \"2.0.0\"\nfiles = [\n    {{file = \"numpy-2.0.0-cp312-cp312-macosx_11_0_arm64.whl\", hash = \"sha256:{}\"}},\n]\n\n[metadata]\nlock-version = \"2.1\"\n",
        "f".repeat(64),
        "e".repeat(64)
    );
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "poetry.lock", &lock2).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        entry(&entries, "urllib3").integrity,
        LockIntegrity::Sha256Hex(sha.into())
    );
    assert_eq!(entry(&entries, "urllib3").resolved, None);
    assert_eq!(entry(&entries, "numpy").integrity, LockIntegrity::None);

    let lock1 = format!(
        "[[package]]\nname = \"urllib3\"\nversion = \"1.26.18\"\n\n[metadata]\nlock-version = \"1.1\"\n\n[metadata.files]\nurllib3 = [\n    {{file = \"urllib3-1.26.18-py2.py3-none-any.whl\", hash = \"sha256:{}\"}},\n]\n",
        sha.to_uppercase()
    );
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "poetry.lock", &lock1).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        entry(&entries, "urllib3").integrity,
        LockIntegrity::Sha256Hex(sha.into()),
        "lowercased"
    );

    let lock0 = format!(
        "[[package]]\nname = \"urllib3\"\nversion = \"1.26.18\"\n\n[metadata]\ncontent-hash = \"x\"\n\n[metadata.hashes]\nurllib3 = [\"{sha}\"]\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "poetry.lock", &lock0).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        entry(&entries, "urllib3").integrity,
        LockIntegrity::None,
        "bare digests name no wheel"
    );
}

#[tokio::test]
async fn pnp_layouts_propagate_the_diagnosis_instead_of_yielding_none() {
    // PnP marker wins over any lockfile — and the diagnosis must
    // PROPAGATE, not collapse into the calm no-lockfile `None`. Under
    // yarn PnP the installed-tree crawl is also structurally empty, so
    // swallowing this here would make `scan` a silent success-0 no-op in
    // every mode.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), ".pnp.cjs", "/* pnp */").await;
    write(tmp.path(), "package-lock.json", PACKAGE_LOCK).await;
    let diag = inventory_npm_lock(tmp.path()).await.unwrap_err();
    assert_eq!(diag.code, "vendor_yarn_berry_unsupported");
    assert!(diag.detail.contains("Plug'n'Play"), "{}", diag.detail);
    assert!(diag.detail.contains("yarn patch"), "{}", diag.detail);

    // pnpm's own `node-linker=pnp` twin (same loader, pnpm store):
    // same channel, pnpm diagnosis.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), ".pnp.cjs", "/* pnp */").await;
    write(tmp.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n").await;
    tokio::fs::create_dir_all(tmp.path().join("node_modules/.pnpm"))
        .await
        .unwrap();
    write(&tmp.path().join("node_modules"), ".modules.yaml", "").await;
    let diag = inventory_npm_lock(tmp.path()).await.unwrap_err();
    assert_eq!(diag.code, "vendor_pnpm_pnp_unsupported");
    assert!(diag.detail.contains("node-linker=pnp"), "{}", diag.detail);

    // And the project-level union surfaces the same diagnosis while
    // still serving the OTHER ecosystems' lockfiles.
    let (entries, unsupported) = inventory_project_diagnosed(tmp.path()).await;
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(unsupported.len(), 1, "{unsupported:?}");
    assert_eq!(unsupported[0].code, "vendor_pnpm_pnp_unsupported");
}

#[cfg(unix)]
fn mkfifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("fifo path has no NUL");
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
    assert_eq!(
        rc,
        0,
        "mkfifo(2) failed: {}",
        std::io::Error::last_os_error()
    );
}

/// A FIFO planted as any inventoried lockfile must fail fast instead of
/// wedging every consumer — scan's lockfile supplement, vendor's
/// auto-fetch, and repair's no-ledger reconstruction all read these
/// files — forever in an `open(2)` that waits for a writer that never
/// comes. Same `open_regular_file` guard class as the vendor siblings
/// (cargo_lock.rs, composer_lock.rs, gem.rs, common.rs). Inventories
/// stay fail-soft: a non-regular lockfile reads as absent.
#[cfg(unix)]
#[tokio::test]
async fn fifo_lockfiles_fail_fast_instead_of_wedging() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    // Every filename this module opens: the per-ecosystem inventories,
    // the npm-family readers (reached without the flavor probe touching
    // the same file via the shrinkwrap/sibling/rush fallbacks).
    let names = [
        "Cargo.lock",
        "go.sum",
        "composer.lock",
        "Gemfile.lock",
        "uv.lock",
        "poetry.lock",
        "requirements.txt",
        "npm-shrinkwrap.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "shrinkwrap.yaml",
        "vlt-lock.json",
    ];
    for name in names {
        mkfifo(&root.join(name));
    }

    // On timeout the open is wedged in a `spawn_blocking` thread that
    // the runtime waits for on shutdown; connect a non-blocking writer
    // to release it so the test can FAIL instead of hanging the suite.
    let deadline = std::time::Duration::from_secs(5);
    let all = async {
        (
            inventory_cargo_lock(&root).await,
            inventory_go_sum(&root).await,
            inventory_composer_lock(&root).await,
            inventory_gemfile_lock(&root).await,
            inventory_pypi_locks(&root).await,
            inventory_package_lock(&root).await,
            inventory_pnpm_lock(&root).await,
            inventory_yarn_classic(&root).await,
            inventory_yarn_berry(&root).await,
            inventory_bun(&root).await,
            inventory_vlt(&root).await,
            inventory_pnpm_lock_rel_in(&ProjectView::Disk(&root), "shrinkwrap.yaml").await,
            gem_remotes(&root).await,
        )
    };
    let Ok(results) = tokio::time::timeout(deadline, all).await else {
        for name in names {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(root.join(name));
        }
        panic!("lockfile inventories must fail fast on FIFO lockfiles");
    };
    let (cargo, go, composer, gem, pypi, npm, pnpm, yarn_c, yarn_b, bun, vlt, legacy, remotes) =
        results;
    for (label, opt) in [
        ("cargo", cargo),
        ("go", go),
        ("composer", composer),
        ("gem", gem),
        ("pypi", pypi),
        ("npm", npm),
        ("pnpm", pnpm),
        ("yarn classic", yarn_c),
        ("yarn berry", yarn_b),
        ("bun", bun),
        ("vlt", vlt),
        ("pnpm legacy", legacy),
    ] {
        assert!(
            opt.is_none(),
            "{label}: a FIFO lockfile must read as absent"
        );
    }
    assert!(remotes.is_empty(), "{remotes:?}");
}

#[tokio::test]
async fn unsupported_flavors_yield_none() {
    // pnpm v6.0: the probe passes it (the 6.0 grammar has a wiring
    // backend), and a dep-less lock inventories to nothing — the calm
    // None, not a refusal.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", "lockfileVersion: '6.0'\n").await;
    assert!(inventory_npm_lock(tmp.path()).await.unwrap().is_none());

    // No lockfile at all.
    let tmp = tempfile::tempdir().unwrap();
    assert!(inventory_npm_lock(tmp.path()).await.unwrap().is_none());
    let (entries, unsupported) = inventory_project_diagnosed(tmp.path()).await;
    assert!(entries.is_empty());
    assert!(unsupported.is_empty(), "{unsupported:?}");
}

/// A version-refused pnpm lock (pnpm 6 wrote 5.3) with NO live sibling
/// and NO dependencies at all: the direct read yields nothing, and the
/// fall-through past it must land on the calm `Ok(None)` via the rush
/// check — never a phantom inventory and never an error.
#[tokio::test]
async fn version_refused_depless_pnpm_lock_yields_calm_none() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "pnpm-lock.yaml", "lockfileVersion: 5.3\n").await;
    assert!(
        inventory_npm_lock(tmp.path()).await.unwrap().is_none(),
        "a dep-less version-refused pnpm lock must inventory to the calm None"
    );
}

/// The union entrypoint reads EVERY ecosystem's lock out of one polyglot
/// root — each per-ecosystem reader is unit-covered, but the union arms
/// (go.sum, pypi, …) only execute here. `lookup` bridges one purl per
/// ecosystem, and an unknown purl type (nuget has no lock inventory)
/// yields None instead of a cross-ecosystem false match.
#[tokio::test]
async fn inventory_project_unions_every_ecosystem_lock() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "package-lock.json", PACKAGE_LOCK).await;
    write(
        tmp.path(),
        "Cargo.lock",
        "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             checksum = \"ddc6f9cc94d67c0e21aaf7eda3a010fd3af78ebf6e096aa6e2e13c79749cce4f\"\n",
    )
    .await;
    write(
        tmp.path(),
        "go.sum",
        "github.com/gin-gonic/gin v1.9.1 h1:4idEAncQnU5cB7BeOkPtxjfCSye0AAm1R0RVIqJ+Jmg=\n",
    )
    .await;
    write(
        tmp.path(),
        "composer.lock",
        r#"{ "packages": [ { "name": "Monolog/Monolog", "version": "v3.5.0",
                 "dist": { "type": "zip", "url": "https://example.com/monolog.zip",
                           "shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } } ] }"#,
    )
    .await;
    write(
        tmp.path(),
        "Gemfile.lock",
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.1.0)\n",
    )
    .await;
    write(tmp.path(), "requirements.txt", "requests==2.31.0\n").await;

    let (entries, unsupported) = inventory_project_diagnosed(tmp.path()).await;
    assert!(unsupported.is_empty(), "{unsupported:?}");
    for purl in [
        "pkg:npm/left-pad@1.3.0",
        "pkg:cargo/serde@1.0.200",
        "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
        "pkg:composer/monolog/monolog@3.5.0",
        "pkg:gem/rails@7.1.0",
        "pkg:pypi/requests@2.31.0",
    ] {
        assert!(
            lookup(&entries, purl).is_some(),
            "the union must serve {purl}: {entries:?}"
        );
    }
    // Unknown purl type: no inventory ever answers for nuget.
    assert!(
        lookup(&entries, "pkg:nuget/Newtonsoft.Json@13.0.1").is_none(),
        "an unrecognized purl type must never match: {entries:?}"
    );
}

/// The `[metadata]` tail of a v1-era Cargo.lock flushes the in-flight
/// block (its key=value lines must not bleed a foreign checksum into the
/// LAST package), and an unsafe name is dropped fail-closed — the
/// lockfile is committed, tamperable input feeding paths/URLs.
#[tokio::test]
async fn cargo_lock_metadata_section_flushes_and_unsafe_name_drops() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "Cargo.lock",
        &format!(
            "version = 3\n\n\
                 [[package]]\nname = \"../evil\"\nversion = \"1.0.0\"\n\
                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                 checksum = \"{}\"\n\n\
                 [[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n\
                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                 checksum = \"{}\"\n\n\
                 [metadata]\n\
                 \"checksum foo 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)\" = \"{}\"\n",
            "a".repeat(64),
            "d".repeat(64),
            "b".repeat(64),
        ),
    )
    .await;

    let entries = inventory_cargo_lock(tmp.path()).await.unwrap();
    assert_eq!(
        entries.len(),
        1,
        "only the safe crates.io package inventories: {entries:?}"
    );
    let serde_entry = entry(&entries, "serde");
    assert_eq!(
        serde_entry.integrity,
        LockIntegrity::Sha256Hex("d".repeat(64)),
        "the [metadata] line's checksum must not bleed into the last block"
    );
    assert!(
        !entries.iter().any(|e| e.name.contains("..")),
        "{entries:?}"
    );
    assert!(!entries.iter().any(|e| e.name == "foo"), "{entries:?}");
}

/// go.sum lines with fewer than 3 fields are skipped, and unsafe module
/// paths / versions are dropped fail-closed (SECURITY: both feed
/// filesystem paths and download URLs).
#[tokio::test]
async fn go_sum_skips_short_and_unsafe_lines() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "go.sum",
        "lonely\n\
             example.com/../up v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
             example.com/mod v1.0.0/../x h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n\
             golang.org/x/text v0.14.0 h1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ=\n",
    )
    .await;

    let entries = inventory_go_sum(tmp.path()).await.unwrap();
    assert_eq!(
        entries.len(),
        1,
        "short and unsafe lines must be skipped: {entries:?}"
    );
    assert_eq!(entries[0].name, "golang.org/x/text");
    assert!(
        !entries
            .iter()
            .any(|e| e.name.contains("..") || e.version.contains("..")),
        "{entries:?}"
    );
}

/// shrinkwrap.yaml BLOCK-mapped `resolution:` with a `tarball:` child
/// AND a following shallower-indented field: the mapping must terminate
/// at the shallower line (the SHRINKWRAP_YAML fixture happens to put
/// resolution last in every entry, so the terminator never ran) and the
/// tarball child must be captured as the resolved URL.
#[tokio::test]
async fn shrinkwrap_block_mapped_tarball_reads_and_stops_at_shallower_indent() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "shrinkwrap.yaml",
        "dependencies:
  left-pad: 1.3.0
packages:
  /left-pad/1.3.0:
    resolution:
      integrity: sha512-blockmapped==
      tarball: https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz
    dev: false
registry: 'https://registry.npmjs.org/'
shrinkwrapVersion: 3
",
    )
    .await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::PnpmLegacy);
    let lp = entry(&entries, "left-pad");
    assert_eq!(
        lp.resolved.as_deref(),
        Some("https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"),
        "the block-mapped tarball child must be captured"
    );
    assert_eq!(
        lp.integrity,
        LockIntegrity::Sri("sha512-blockmapped==".into()),
        "the shallower `dev:` line must terminate the mapping without eating fields"
    );
}

/// A registry-shaped pnpm key (digit version) whose resolution tarball
/// points into `.socket/vendor/` is OUR OWN vendored artifact, not a
/// registry dependency — self-exclusion fail-closed. (Rewired v9 locks
/// are keyed `name@file:…` and die at the digit check instead, but a
/// crafted or v5.4-era lock can present exactly this shape.)
#[tokio::test]
async fn pnpm_registry_keyed_entry_with_vendored_tarball_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "pnpm-lock.yaml",
        "lockfileVersion: '6.0'

packages:

  /left-pad@1.3.0:
    resolution: {integrity: sha512-x==, tarball: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz}

  /other@2.0.0:
    resolution: {integrity: sha512-y==}
",
    )
    .await;

    let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert!(
        !entries.iter().any(|e| e.name == "left-pad"),
        "a vendored tarball must self-exclude even behind a registry key: {entries:?}"
    );
    assert_eq!(
        entry(&entries, "other").integrity,
        LockIntegrity::Sri("sha512-y==".into())
    );
}

/// #1271: a block keyed by an empty range (`left-pad@:` from
/// `"left-pad": ""`), alone or merged ahead of another range, is a
/// registry package lock-only discovery sees.
#[tokio::test]
async fn yarn_classic_empty_range_key_is_inventoried() {
    for key in [
        "left-pad@:",
        "left-pad@, left-pad@^1.3.0:",
        "\"@scope/pkg@\":",
    ] {
        let name = if key.contains("@scope") {
            "@scope/pkg"
        } else {
            "left-pad"
        };
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "yarn.lock",
            &format!(
                "# yarn lockfile v1\n\n\n{key}\n  version \"1.3.0\"\n  \
                 resolved \"https://registry.yarnpkg.com/{name}/-/x-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e\"\n"
            ),
        )
        .await;
        let entries = inventory_yarn_classic(tmp.path()).await.unwrap();
        let e = entry(&entries, name);
        assert_eq!(e.version, "1.3.0", "{key}");
        assert!(e.resolved.is_some(), "{key}: a registry copy");
    }
}

/// Real classic-lock degenerations: a `resolved` URL without the legacy
/// `#sha1` fragment (registries that strip fragments) and a block with
/// no `resolved` at all (offline-pruned locks). Both stay listed for
/// discovery with no verifier — never dropped, never guessed.
#[tokio::test]
async fn yarn_classic_fragmentless_and_resolvedless_blocks_stay_discovery_only() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "yarn.lock",
        "# yarn lockfile v1\n\n\
             no-fragment@^1.0.0:\n  version \"1.0.0\"\n  \
             resolved \"https://registry.npmjs.org/no-fragment/-/no-fragment-1.0.0.tgz\"\n\n\
             no-resolved@^2.0.0:\n  version \"2.0.0\"\n",
    )
    .await;

    let entries = inventory_yarn_classic(tmp.path()).await.unwrap();
    let nf = entry(&entries, "no-fragment");
    assert_eq!(
        nf.resolved.as_deref(),
        Some("https://registry.npmjs.org/no-fragment/-/no-fragment-1.0.0.tgz"),
        "a fragmentless URL is still a usable artifact URL"
    );
    assert_eq!(nf.integrity, LockIntegrity::None);
    let nr = entry(&entries, "no-resolved");
    assert_eq!(nr.resolved, None);
    assert_eq!(nr.integrity, LockIntegrity::None);
}

/// bun.lock is attacker-shaped committed input; each malformed 4-tuple
/// (undecodable spec/registry/integrity elements, unsplittable spec,
/// non-registry version) is skipped fail-soft — the well-formed entry
/// still inventories and no malformed one leaks through.
#[tokio::test]
async fn bun_malformed_tuples_are_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "bun.lock",
        r#"{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "fixture", "dependencies": { "left-pad": "1.3.0" } },
  },
  "packages": {
    "left-pad": ["left-pad@1.3.0", "", {}, "sha512-XI5MPz=="],
    "bad-elem0": [123, "", {}, "sha512-a=="],
    "noat": ["noatsign", "", {}, "sha512-b=="],
    "wsdep": ["wsdep@workspace:*", "", {}, "sha512-c=="],
    "badreg": ["badreg@1.0.0", 42, {}, "sha512-d=="],
    "badint": ["badint@1.0.0", "", {}, 99],
  }
}
"#,
    )
    .await;

    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Bun);
    assert_eq!(
        sorted_pairs(&entries),
        vec![("left-pad".into(), "1.3.0".into())],
        "every malformed tuple must be skipped, the good one kept"
    );
}

/// The hosted rewriter's URL 3-tuple `["left-pad@https://…/left-pad-1.3.0.tgz",
/// {}, "sha512-…"]` is still the registry package, fetched from the patch
/// host (#720): every committed hosted-rewriter output (lock v0 / v1 / v2,
/// CRLF, alias and nested keys, workspace-nested instances) inventories
/// `left-pad@1.3.0`, so a lockfile-only re-run can rediscover a hosted pin
/// (pnpm / vlt / berry parity). The entry is identity only: the URL and
/// sha512 belong to the patched artifact, not a pristine registry source.
#[tokio::test]
async fn bun_text_hosted_pins_inventory_as_their_registry_package() {
    const UUID: &str = "77777777-7777-7777-7777-777777777777";
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/redirect/npm/bun");
    for case in [
        "alias",
        "basic",
        "custom-registry",
        "lock-v0",
        "lock-v1-workspace",
        "lock-v2",
        "lock-v2-crlf",
        "lock-v2-workspace-nested",
        "lock-v3-nested-overrides",
        "nested-entry",
        "re-redirect-stale-url",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let lock = std::fs::read_to_string(fixtures.join(case).join("expected/bun.lock")).unwrap();
        write(tmp.path(), "bun.lock", &lock).await;
        let (flavor, entries) = inventory_npm_lock(tmp.path())
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{case}: no inventory"));
        assert_eq!(flavor, NpmLockFlavor::Bun, "{case}");
        assert!(lock.contains(UUID), "{case}: fixture must be hosted-wired");
        let left_pad = entry(&entries, "left-pad");
        assert_eq!(left_pad.version, "1.3.0", "{case}");
        // Identity only: the URL and sha512 are the patched artifact's.
        assert_eq!(left_pad.resolved, None, "{case}");
        assert_eq!(left_pad.integrity, LockIntegrity::None, "{case}");
    }
}

/// A Bun < 1.3.10 re-save drops a URL 3-tuple's sha512, leaving the 2-tuple
/// `["left-pad@https://…/left-pad-1.3.0.tgz", {}]`: still the hosted pin, so
/// it is still inventoried.
/// A URL whose leaf is not the package's own `<name>-<version>.tgz` (a
/// user's arbitrary tarball dependency) and our vendored 3-tuple stay out.
#[tokio::test]
async fn bun_text_hosted_pin_shapes_and_non_pins() {
    let hosted = "https://patch.socket.dev/patch/npm/11111111-1111-1111-1111-111111111111/77777777-7777-7777-7777-777777777777";
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "bun.lock",
        &format!(
            r#"{{
  "lockfileVersion": 2,
  "workspaces": {{
    "": {{ "name": "fixture" }},
  }},
  "packages": {{
    "left-pad": ["left-pad@{hosted}/left-pad-1.3.0.tgz", {{}}],
    "@scope/pkg": ["@scope/pkg@{hosted}/pkg-2.0.0.tgz", {{}}, "sha512-c2NvcGU="],
    "mismatched": ["mismatched@{hosted}/left-pad-1.3.0.tgz", {{}}, "sha512-bWlz"],
    "noversion": ["noversion@https://example.com/noversion.tgz", {{}}, "sha512-bm92"],
    "vendored": ["vendored@./.socket/vendor/npm/77777777-7777-7777-7777-777777777777/vendored-1.0.0.tgz", {{}}, "sha512-dmVu"],
  }}
}}
"#
        ),
    )
    .await;

    let (_, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("@scope/pkg".into(), "2.0.0".into()),
            ("left-pad".into(), "1.3.0".into()),
        ],
        "{entries:?}"
    );
    for e in &entries {
        assert_eq!(
            (&e.resolved, &e.integrity),
            (&None, &LockIntegrity::None),
            "{e:?}"
        );
    }
}

/// The binary twin of [`bun_text_hosted_pins_inventory_as_their_registry_package`]:
/// a `bun.lockb` record the hosted rewriter re-pointed at a patch-host
/// tarball carries no registry version, and is recovered from its URL leaf
/// (identity only, like the text pin).
#[tokio::test]
async fn bun_binary_hosted_pins_inventory_as_their_registry_package() {
    let bytes = include_bytes!("../../../tests/fixtures/bun-lockb/1.1.45/bun.lockb");
    let mut lock = super::super::bun_lockb::BunLockb::parse(bytes).unwrap();
    let packages = lock.packages().unwrap();
    let id_of = |name: &str| packages.iter().find(|p| p.name == name).unwrap().id;
    let hosted = "https://patch.socket.dev/patch/npm/11111111-1111-1111-1111-111111111111/77777777-7777-7777-7777-777777777777/minimist-1.2.2.tgz";
    let sri = format!("sha512-{}", "A".repeat(86) + "==");
    lock.set_package(id_of("minimist"), hosted, &sri).unwrap();
    // A tarball record whose leaf does not name the package stays out.
    lock.set_package(id_of("is-number"), "https://example.com/other.tgz", &sri)
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(tmp.path().join("bun.lockb"), lock.bytes())
        .await
        .unwrap();

    let (entries, diagnoses) = inventory_project_diagnosed(tmp.path()).await;
    assert!(diagnoses.is_empty(), "{diagnoses:?}");
    assert_eq!(
        sorted_pairs(&entries),
        vec![("minimist".into(), "1.2.2".into())]
    );
    let minimist = entry(&entries, "minimist");
    assert_eq!(minimist.resolved, None);
    assert_eq!(minimist.integrity, LockIntegrity::None);
}

/// A composer.lock saved with a UTF-8 BOM inventories past it, as lockfile
/// discovery and the vendored backend read it; before, the whole lock
/// vanished from the inventory. A second BOM is content (unparseable).
#[tokio::test]
async fn composer_lock_with_a_bom_inventories_its_entries() {
    let lock = r#"{"packages": [{"name": "good/pkg", "version": "1.0.0",
        "dist": {"type": "zip", "url": "https://example.com/p.zip",
                 "shasum": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}]}"#;
    let bom = crate::formats::text::BOM;
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "composer.lock", &format!("{bom}{lock}")).await;
    let entries = inventory_composer_lock(tmp.path()).await.unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].purl, "pkg:composer/good/pkg@1.0.0");
    assert!(matches!(entries[0].integrity, LockIntegrity::Sha1Hex(_)));

    write(tmp.path(), "composer.lock", &format!("{bom}{bom}{lock}")).await;
    assert!(inventory_composer_lock(tmp.path()).await.is_none());
}

/// composer.lock packages missing a name or version are skipped, and
/// names that are unsafe or not `vendor/pkg`-shaped are dropped
/// fail-closed (SECURITY: they feed paths and download URLs).
#[tokio::test]
async fn composer_lock_drops_nameless_versionless_and_unsafe_packages() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "composer.lock",
        r#"{
  "packages": [
    { "version": "1.0.0" },
    { "name": "nameless/partner" },
    { "name": "singleseg", "version": "1.0.0" },
    { "name": "a/../b", "version": "1.0.0" },
    { "name": "good/pkg", "version": "1.0.0" }
  ]
}"#,
    )
    .await;

    let entries = inventory_composer_lock(tmp.path()).await.unwrap();
    assert_eq!(
        entries.len(),
        1,
        "only the well-formed safe package inventories: {entries:?}"
    );
    assert_eq!(entries[0].purl, "pkg:composer/good/pkg@1.0.0");
}

/// The pre-multisource Gemfile.lock shape: ONE remote-less GEM section
/// defaults to rubygems.org. Rides along: an unsafe spec name is dropped
/// fail-closed, and a CHECKSUMS value that is not 64-hex is ignored (the
/// entry stays discovery-fetchable but unverified — LockIntegrity::None).
#[tokio::test]
async fn gemfile_lock_remoteless_single_section_defaults_to_rubygems() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "Gemfile.lock",
        "GEM\n  specs:\n    rake (13.0.6)\n    ../evil (1.0.0)\n\n\
             CHECKSUMS\n  rake (13.0.6) sha256=zznothexzznothexzznothexzznothex\n",
    )
    .await;

    let entries = inventory_gemfile_lock(tmp.path()).await.unwrap();
    assert_eq!(
        entries.len(),
        1,
        "the unsafe spec name must be dropped: {entries:?}"
    );
    let rake = entry(&entries, "rake");
    assert_eq!(
        rake.resolved.as_deref(),
        Some("https://rubygems.org/downloads/rake-13.0.6.gem"),
        "a lone remote-less GEM section defaults to rubygems.org"
    );
    assert_eq!(
        rake.integrity,
        LockIntegrity::None,
        "a non-64-hex CHECKSUMS value must be ignored"
    );
}

/// A poetry.lock with zero `[[package]]` blocks yields None, which
/// routes `inventory_pypi_locks` onward to requirements.txt — where a
/// non-digit-version pin is guard-dropped; and a requirements.txt with
/// no `==` pin at all yields None.
#[tokio::test]
async fn depless_poetry_lock_falls_through_to_requirements() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "poetry.lock",
        "[metadata]\nlock-version = \"2.0\"\n",
    )
    .await;
    write(
        tmp.path(),
        "requirements.txt",
        "requests==2.31.0\nbad==vNaN\n",
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![("requests".into(), "2.31.0".into())],
        "a package-less poetry.lock must route onward; the vNaN pin is dropped"
    );

    // No exact pin anywhere: the calm None, not an empty inventory.
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "requirements.txt",
        "# comment\n-r other.txt\nflask>=2.0\n",
    )
    .await;
    assert!(inventory_pypi_locks(tmp.path()).await.is_none());
}

/// requirements.txt pins read with the shared exact-pin rule
/// (`utils::requirements::exact_pin`, the one lockfile discovery uses): a
/// wildcard or arbitrary-equality pin is no exact version, so it is not
/// inventoried as one (never `pkg:pypi/six@1.*`).
#[tokio::test]
async fn requirements_wildcard_pins_are_not_exact_versions() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "requirements.txt",
        "six==1.*\nattrs===23.1.0\nidna==3.*  # wildcard\nrequests[socks]==2.31.0 ; python_version >= \"3.8\"\n",
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![("requests".into(), "2.31.0".into())]
    );
}

/// `pure_wheel_from_uv_unit` rejection fall-throughs: a pure wheel whose
/// hash is not 64-hex, one with no hash at all, and one whose URL is not
/// http(s) all yield None — fail-closed, never a guessed pairing.
#[tokio::test]
async fn pure_wheel_rejects_short_hash_missing_hash_and_non_http_url() {
    let short = "wheels = [{ url = \"https://h/x-1.0-py3-none-any.whl\", hash = \"sha256:abcd\" }]";
    assert_eq!(pure_wheel_from_uv_unit(short), None, "short hash");

    let hashless = "wheels = [{ url = \"https://h/x-1.0-py3-none-any.whl\" }]";
    assert_eq!(pure_wheel_from_uv_unit(hashless), None, "no hash");

    let ftp = format!(
        "wheels = [{{ url = \"ftp://h/x-1.0-py3-none-any.whl\", hash = \"sha256:{}\" }}]",
        "a".repeat(64)
    );
    assert_eq!(pure_wheel_from_uv_unit(&ftp), None, "non-http url");
}

/// `PnpmPackage::resolution_tokens` exposes the raw `resolution:` value the
/// grammar refused (a nested map, a duplicate key, a wrapped flow map), so
/// lockfile discovery can still tell a Socket-shaped entry from anything
/// else without locating resolution lines itself.
#[test]
fn pnpm_resolution_tokens_cover_maps_the_grammar_refuses() {
    let url = "https://patch.socket.dev/patch/npm/x/1.0.0/g/u/x-1.0.0.tgz";
    let lock = format!(
        "lockfileVersion: '9.0'\n\npackages:\n\n  x@1.0.0:\n    resolution:\n      tarball: {url}\n      nested:\n        a: b\n\n  y@1.0.0:\n    resolution: {{integrity: sha512-a}}\n    resolution: {{tarball: '{url}'}}\n\n  z@1.0.0:\n    resolution: {{integrity: sha512-z,\n      tarball: \"{url}\"}}\n\n  ok@1.0.0:\n    resolution: {{integrity: sha512-ok}}\n"
    );
    let parsed = crate::formats::pnpm::PnpmLock::parse(&lock);
    let packages = parsed.packages();
    let by_key = |key: &str| packages.iter().find(|p| p.key == key).unwrap();
    for key in ["x@1.0.0", "y@1.0.0", "z@1.0.0"] {
        let package = by_key(key);
        assert!(
            package.resolution.is_none(),
            "{key}: the grammar refuses it"
        );
        assert!(
            package.resolution_tokens().contains(&url),
            "{key}: the resolution URL is not among the entry's resolution values"
        );
    }
    let ok = by_key("ok@1.0.0");
    assert!(ok.resolution.is_some());
    assert_eq!(ok.resolution_tokens(), vec!["integrity:", "sha512-ok"]);
}

// ── vlt ───────────────────────────────────────────────────────────────

const VLT_UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

fn vlt_lock(options: &str, nodes: &[&str]) -> String {
    format!(
        "{{\n  \"lockfileVersion\": 1,\n  \"options\": {options},\n  \"nodes\": {{\n{}\n  }},\n  \"edges\": {{}}\n}}\n",
        nodes
            .iter()
            .map(|n| format!("    {n}"))
            .collect::<Vec<_>>()
            .join(",\n")
    )
}

#[tokio::test]
async fn vlt_registry_nodes_inventory_with_their_location_and_integrity() {
    let hosted = format!("https://patch.socket.dev/patch/npm/t/{VLT_UUID}/left-pad-1.3.0.tgz");
    let vendored = format!(".socket/vendor/npm/{VLT_UUID}/ms-2.1.3/node_modules/ms");
    let lock = vlt_lock(
        r#"{"registries": {"acme": "https://npm.acme.test"}}"#,
        &[
            &format!(r#""~npm~left-pad@1.3.0": [0,"left-pad","sha512-PATCHED==","{hosted}"]"#),
            r#""~npm~@scope+pkg@2.0.0": [0,"@scope/pkg","sha512-scoped=="]"#,
            r#""~acme~private@1.0.0": [0,"private","sha512-acme=="]"#,
            r#""~ghost~lost@1.0.0": [0,"lost","sha512-lost=="]"#,
            r#""~http_c++127.0.0.1_c4873+~u@1.0.0": [0,"u"]"#,
            r#""~npm~alias-name@1.0.0": [0,"other"]"#,
            &format!(
                r#""file~.socket+vendor+npm+{VLT_UUID}+ms-2.1.3+node__modules+ms": [0,"ms",null,"{vendored}"]"#
            ),
            r#""git~github_cu+p~": [0,"p"]"#,
        ],
    );
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "vlt-lock.json", &lock).await;
    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Vlt);
    let mut names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["@scope/pkg", "left-pad", "lost", "private", "u"]);

    let left_pad = entry(&entries, "left-pad");
    assert_eq!(left_pad.resolved.as_deref(), Some(hosted.as_str()));
    assert_eq!(
        left_pad.integrity,
        LockIntegrity::Sri("sha512-PATCHED==".into())
    );
    assert_eq!(
        entry(&entries, "@scope/pkg").resolved.as_deref(),
        Some("https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz")
    );
    assert_eq!(
        entry(&entries, "private").resolved.as_deref(),
        Some("https://npm.acme.test/private/-/private-1.0.0.tgz")
    );
    assert_eq!(entry(&entries, "lost").resolved, None);
    let u = entry(&entries, "u");
    assert_eq!(
        u.resolved.as_deref(),
        Some("http://127.0.0.1:4873/u/-/u-1.0.0.tgz")
    );
    assert_eq!(u.integrity, LockIntegrity::None);
    assert_eq!(inventory_vlt(tmp.path()).await.unwrap().len(), 5);
}

#[tokio::test]
async fn vlt_default_registry_base_follows_the_lock_options() {
    for (options, want) in [
        (r#"{"registry": "https://r.test"}"#, "https://r.test/"),
        (
            r#"{"registries": {"npm": "https://mirror.test/npm/"}}"#,
            "https://mirror.test/npm/",
        ),
        ("{}", "https://registry.npmjs.org/"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let lock = vlt_lock(options, &[r#""~npm~a@1.0.0": [0,"a","sha512-a=="]"#]);
        write(tmp.path(), "vlt-lock.json", &lock).await;
        let entries = inventory_vlt(tmp.path()).await.unwrap();
        assert_eq!(
            entries[0].resolved.as_deref(),
            Some(format!("{want}a/-/a-1.0.0.tgz").as_str()),
            "{options}"
        );
    }
}

#[tokio::test]
async fn vlt_inventory_resolves_registries_through_the_shared_registry_base() {
    use crate::vendor::vlt_lock_text::REGISTRY_BASE_CASES;
    for (era, segment, options, want) in REGISTRY_BASE_CASES {
        // A URL segment is percent-encoded in a DepID; the table's other
        // rows cover every precedence rule.
        if segment.starts_with("http") {
            continue;
        }
        let tmp = tempfile::tempdir().unwrap();
        let delimiter = era.delimiter();
        let name = crate::vendor::vlt_lock_text::encode_segment("@s/a@1.0.0", *era);
        let node = format!(r#""{delimiter}{segment}{delimiter}{name}": [0,"@s/a","sha512-a=="]"#);
        let lock = vlt_lock(options, &[node.as_str()]);
        let lock = if *era == crate::vendor::vlt_lock_text::DepIdEra::Legacy {
            lock.replacen("\"lockfileVersion\": 1", "\"lockfileVersion\": 0", 1)
        } else {
            lock
        };
        write(tmp.path(), "vlt-lock.json", &lock).await;
        let entries = inventory_vlt(tmp.path()).await.unwrap();
        assert_eq!(entries.len(), 1, "{segment:?} {options}");
        assert_eq!(
            entries[0].resolved,
            want.map(|base| format!("{base}@s/a/-/a-1.0.0.tgz")),
            "{segment:?} {options}"
        );
    }
}

#[tokio::test]
async fn vlt_inventory_honors_scope_for_named_and_url_registry_segments() {
    use crate::vendor::vlt_lock_text::{encode_segment, DepIdEra, SCOPED_REGISTRY_OPTIONS};
    for segment in ["", "npm", "corp", "https://explicit.example/npm"] {
        let tmp = tempfile::tempdir().unwrap();
        let node = format!(
            r#""~{}~@s+a@1.0.0": [0,"@s/a","sha512-a=="]"#,
            encode_segment(segment, DepIdEra::Tilde)
        );
        write(
            tmp.path(),
            "vlt-lock.json",
            &vlt_lock(SCOPED_REGISTRY_OPTIONS, &[&node]),
        )
        .await;
        let entries = inventory_vlt(tmp.path()).await.unwrap();
        assert_eq!(entries.len(), 1, "{segment}");
        assert_eq!(
            entries[0].resolved.as_deref(),
            Some("https://a.example/@s/a/-/a-1.0.0.tgz"),
            "{segment}"
        );
    }
}

#[tokio::test]
async fn unreadable_vlt_locks_inventory_to_nothing() {
    let good = vlt_lock("{}", &[r#""~npm~a@1.0.0": [0,"a","sha512-a=="]"#]);
    for lock in [
        format!("\u{feff}{good}"),
        good.replace("\"lockfileVersion\": 1", "\"lockfileVersion\": 2"),
        "{\"lockfileVersion\": 1,".to_string(),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "vlt-lock.json", &lock).await;
        assert!(inventory_vlt(tmp.path()).await.is_none(), "{lock:?}");
        assert!(inventory_project(tmp.path()).await.is_empty(), "{lock:?}");
    }
    // A pre-lockfileVersion lock is still read-only readable.
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "vlt-lock.json",
        &good
            .replace("  \"lockfileVersion\": 1,\n", "")
            .replace("~npm~", "··"),
    )
    .await;
    assert_eq!(inventory_vlt(tmp.path()).await.unwrap().len(), 1);
}

#[tokio::test]
async fn vlt_lock_wins_the_sibling_order_behind_a_refused_pnpm_lock() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "vlt-lock.json",
        &vlt_lock("{}", &[r#""~npm~a@1.0.0": [0,"a","sha512-a=="]"#]),
    )
    .await;
    write(tmp.path(), "package-lock.json", PACKAGE_LOCK).await;
    let (flavor, entries) = inventory_npm_lock(tmp.path()).await.unwrap().unwrap();
    assert_eq!(flavor, NpmLockFlavor::Vlt);
    assert_eq!(entries.len(), 1);
    let (flavor, entries) = super::npm_family::inventory_live_sibling_lock_in(
        &super::view::ProjectView::Disk(tmp.path()),
    )
    .await
    .unwrap();
    assert_eq!(flavor, NpmLockFlavor::Vlt);
    assert_eq!(entries.len(), 1);
}

/// A requirements.txt the HOSTED redirect already rewrote must still
/// inventory as the package it pins.
///
/// The rewriter turns `name==X` into the PEP 508 direct reference
/// `name @ <patch-server url> --hash=sha256:…`, which the exact-pin rule
/// does not match — without the direct-reference reader every redirected
/// line would drop out of the inventory and a second hosted run over a wet
/// requirements.txt would undercount its patched packages. uv.lock keeps its `[[package]]`
/// name/version through the same rewrite; requirements.txt must too, the
/// way Pipfile.lock's own reader already keeps a Socket-written reference
/// (`socket_reference_coords`).
#[tokio::test]
async fn already_redirected_requirements_lines_stay_in_the_inventory() {
    const GRANT: &str = "11111111-1111-1111-1111-111111111111";
    const PATCH: &str = "33333333-3333-3333-3333-333333333333";
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "requirements.txt",
        &format!(
            "requests[security] @ https://patch.socket.dev/patch/pypi/requests/2.28.1/{GRANT}/{PATCH}/requests-2.28.1-py3-none-any.whl ; python_version >= \"3.7\" --hash=sha256:{sha}\n\
             urllib3 @ https://patch.socket.dev/patch/pypi/urllib3/1.26.18/{GRANT}/{PATCH}/urllib3-1.26.18-py2.py3-none-any.whl --hash=sha256:{sha}\n\
             flask==3.0.0\n\
             local-thing @ file:///home/me/wheels/local_thing-1.0-py3-none-any.whl\n",
            sha = "c".repeat(64),
        ),
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("flask".to_string(), "3.0.0".to_string()),
            ("requests".to_string(), "2.28.1".to_string()),
            ("urllib3".to_string(), "1.26.18".to_string()),
        ],
        "a user's own file reference stays out; ours come back as the \
         package they replace: {entries:?}"
    );
    // The in-memory hosted engine inventories through the same reader
    // over a `ProjectView::Memory`: it must see the same packages.
    let mut project = MemoryProject::new();
    project.insert_text(
        "requirements.txt",
        std::fs::read_to_string(tmp.path().join("requirements.txt")).unwrap(),
    );
    let in_memory = super::pypi::inventory_pypi_locks_in(&ProjectView::Memory(&project))
        .await
        .unwrap();
    assert_eq!(
        sorted_pairs(&in_memory),
        sorted_pairs(&entries),
        "the in-memory view reads a rewired requirements.txt the same way: {in_memory:?}"
    );
    // Discovery-only, exactly like the `==` pins beside them: the pinned
    // artifact is the PATCHED one, so it must never be fetched as pristine.
    for e in &entries {
        assert_eq!(e.integrity, LockIntegrity::None, "{e:?}");
        assert_eq!(e.resolved, None, "{e:?}");
    }
}

/// The two requirements grammars — the one the hosted rewriter WRITES and
/// the one the inventory READS — must agree: rewrite a real pin and feed
/// the output straight back in.
#[tokio::test]
async fn the_hosted_rewriters_own_output_reinventories() {
    use crate::patch::redirect::{rewrite_registry_redirect, DepOverride, Integrity};

    let tmp = tempfile::tempdir().unwrap();
    let source = "requests==2.28.1 --hash=sha256:old\nflask==3.0.0\n";
    let dep = DepOverride {
        ecosystem: "pypi".into(),
        name: "requests".into(),
        namespace: None,
        version: "2.28.1".into(),
        token: "11111111-1111-1111-1111-111111111111".into(),
        patch_uuid: "33333333-3333-3333-3333-333333333333".into(),
        artifact_url: "https://patch.socket.dev/patch/pypi/requests/2.28.1/\
                       11111111-1111-1111-1111-111111111111/\
                       33333333-3333-3333-3333-333333333333/\
                       requests-2.28.1-py3-none-any.whl"
            .into(),
        integrity: Integrity {
            sha256: Some("c".repeat(64)),
            ..Default::default()
        },
        npm_registry_url: None,
        registry_override: None,
    };
    let rewritten = rewrite_registry_redirect(
        &std::collections::BTreeMap::from([("requirements.txt".to_string(), source.to_string())]),
        std::slice::from_ref(&dep),
    );
    let wet = rewritten
        .files
        .get("requirements.txt")
        .expect("the rewriter must have rewritten the pin");
    write(tmp.path(), "requirements.txt", wet).await;

    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("flask".to_string(), "3.0.0".to_string()),
            ("requests".to_string(), "2.28.1".to_string()),
        ],
        "wet requirements.txt:\n{wet}\nentries: {entries:?}"
    );
}

/// The VENDORED requirements.txt shape must inventory too.
///
/// `already_redirected_requirements_lines_stay_in_the_inventory` covers the
/// hosted `name @ <url>` half. The vendored writer emits something else
/// entirely — a BARE path line,
/// `./<rel wheel>[ ; marker] --hash=sha256:<hex>  # socket-patch vendor:
/// <name>==<ver>` (`vendor::pypi_requirements::vendor_line`) — with no
/// `name @` at all, so the direct-reference reader never sees it and the
/// package would drop out of the inventory just like unread hosted lines.
/// The `socket-patch vendor:` comment tag is the name/version the writer
/// left for its readers; cross-check it against the path's own coordinates.
#[tokio::test]
async fn already_vendored_requirements_lines_stay_in_the_inventory() {
    const UUID: &str = "33333333-3333-3333-3333-333333333333";
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "requirements.txt",
        &format!(
            "./.socket/vendor/pypi/{UUID}/requests-2.28.1-py3-none-any.whl \
             --hash=sha256:{sha}  # socket-patch vendor: requests==2.28.1\n\
             ./.socket/vendor/pypi/{UUID}/urllib3-1.26.18-py2.py3-none-any.whl ; \
             python_version >= \"3.7\" --hash=sha256:{sha}  \
             # socket-patch vendor: urllib3==1.26.18 (transitive)\n\
             flask==3.0.0\n\
             ./wheels/local_thing-1.0-py3-none-any.whl\n",
            sha = "c".repeat(64),
        ),
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("flask".to_string(), "3.0.0".to_string()),
            ("requests".to_string(), "2.28.1".to_string()),
            ("urllib3".to_string(), "1.26.18".to_string()),
        ],
        "a user's own wheel path stays out; ours come back as the package \
         they replace: {entries:?}"
    );
    for e in &entries {
        assert_eq!(e.integrity, LockIntegrity::None, "{e:?}");
        assert_eq!(e.resolved, None, "{e:?}");
    }
}

/// #977: pip never reads the `socket-patch vendor:` tag, so a vendored line
/// whose tag was edited away or stripped still installs the package and is
/// named by its wheel. A tag naming another package still keeps it out.
#[tokio::test]
async fn vendored_requirements_lines_without_their_tag_stay_in_the_inventory() {
    const UUID: &str = "55555555-5555-5555-5555-555555555555";
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "requirements.txt",
        &format!(
            "./.socket/vendor/pypi/{UUID}/requests-2.28.1-py3-none-any.whl \
             --hash=sha256:{sha}\n\
             ./.socket/vendor/pypi/{UUID}/six-1.16.0-py2.py3-none-any.whl  # CVE fix\n\
             ./.socket/vendor/pypi/{UUID}/idna-3.7-py3-none-any.whl  \
             # socket-patch vendor: urllib3==1.26.18\n",
            sha = "c".repeat(64),
        ),
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("requests".to_string(), "2.28.1".to_string()),
            ("six".to_string(), "1.16.0".to_string()),
        ],
        "{entries:?}"
    );
}

/// The vendored writer's OWN output must re-inventory: build the line with
/// the writer's formatter and feed it straight back in.
#[tokio::test]
async fn the_vendored_requirements_writers_own_output_reinventories() {
    const UUID: &str = "44444444-4444-4444-4444-444444444444";
    let tmp = tempfile::tempdir().unwrap();
    let line = crate::vendor::pypi_requirements::vendor_line(
        &format!(".socket/vendor/pypi/{UUID}/requests-2.28.1-py3-none-any.whl"),
        Some(&"c".repeat(64)),
        "requests",
        "2.28.1",
        &None,
        false,
    );
    write(tmp.path(), "requirements.txt", &format!("{line}\n")).await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![("requests".to_string(), "2.28.1".to_string())],
        "wet requirements.txt:\n{line}\nentries: {entries:?}"
    );
}

/// #523: pip reads `six == 1.15.0`, `six ==1.15.0`, `six== 1.15.0`,
/// `six[x] == 1.15.0` and the legacy `six (==1.15.0)` exactly like
/// `six==1.15.0`, and so does the hosted rewriter — the lock-only
/// inventory must too, or a fresh checkout never asks for the patch.
#[tokio::test]
async fn requirements_spaced_and_parenthesised_pins_are_inventoried() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "requirements.txt",
        "six == 1.15.0\n\
         idna ==3.7\n\
         attrs== 23.1.0\n\
         requests[socks] == 2.31.0 ; python_version >= \"3.8\"\n\
         certifi (==2024.2.2)\n\
         urllib3 ( == 1.26.18 )  # legacy parens\n\
         flask == 3.0.0 \\\n    --hash=sha256:{sha}\n\
         jinja2 == 3.*\n\
         click == 8.0,<9\n"
            .replace("{sha}", &"d".repeat(64))
            .as_str(),
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("attrs".to_string(), "23.1.0".to_string()),
            ("certifi".to_string(), "2024.2.2".to_string()),
            ("flask".to_string(), "3.0.0".to_string()),
            ("idna".to_string(), "3.7".to_string()),
            ("requests".to_string(), "2.31.0".to_string()),
            ("six".to_string(), "1.15.0".to_string()),
            ("urllib3".to_string(), "1.26.18".to_string()),
        ],
        "{entries:?}"
    );
    assert_eq!(
        entry(&entries, "flask").integrity,
        LockIntegrity::Sha256AnyOf(vec!["d".repeat(64)]),
        "a spaced pin keeps its --hash digest"
    );
}

/// #412: pins reached through in-root `-r` / `--requirement` includes
/// (resolved against the INCLUDING file's directory) join the lock-only
/// inventory — the same tree the vendored writer edits. `-c` constraints
/// and out-of-root includes are not followed; include cycles terminate.
#[tokio::test]
async fn requirements_in_root_includes_are_inventoried() {
    let outer = tempfile::tempdir().unwrap();
    let root = outer.path().join("proj");
    tokio::fs::create_dir_all(&root).await.unwrap();
    write(
        &root,
        "requirements.txt",
        "-r requirements/base.txt\n--requirement=requirements/dev.txt\n-c constraints.txt\n-r ../outside.txt\nflask==3.0.0\n",
    )
    .await;
    write_nested(
        &root,
        "requirements/base.txt",
        "six==1.16.0\n-r common/extra.txt\n",
    )
    .await;
    // Relative to requirements/, not to the root.
    write_nested(
        &root,
        "requirements/common/extra.txt",
        "idna == 3.7\n-r ../base.txt\n",
    )
    .await;
    write_nested(&root, "requirements/dev.txt", "-rbase.txt\npytest==8.0.0\n").await;
    write(&root, "constraints.txt", "attrs==23.1.0\n").await;
    write(outer.path(), "outside.txt", "click==8.1.7\n").await;

    let entries = inventory_pypi_locks(&root).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("flask".to_string(), "3.0.0".to_string()),
            ("idna".to_string(), "3.7".to_string()),
            ("pytest".to_string(), "8.0.0".to_string()),
            ("six".to_string(), "1.16.0".to_string()),
        ],
        "{entries:?}"
    );

    // A root file holding ONLY an include still yields the included pins
    // (the #412 repro layout).
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "requirements.txt", "-r requirements/base.txt\n").await;
    write_nested(tmp.path(), "requirements/base.txt", "six==1.16.0\n").await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![("six".to_string(), "1.16.0".to_string())]
    );

    // The in-memory hosted engine reads the same tree.
    let mut project = MemoryProject::new();
    project.insert_text("requirements.txt", "-r requirements/base.txt\n");
    project.insert_text("requirements/base.txt", "six==1.16.0\n");
    let in_memory = super::pypi::inventory_pypi_locks_in(&ProjectView::Memory(&project))
        .await
        .unwrap();
    assert_eq!(sorted_pairs(&in_memory), sorted_pairs(&entries));
}

/// #1249: pip's `join_lines` strips the backslash of a continued line
/// that is the file's last and flushes it at EOF, so `six==1.16.0 \` with
/// nothing after it installs six 1.16.0. Lock-only discovery reads it as
/// that pin, in the root file and in a `-r` include, LF and CRLF.
#[tokio::test]
async fn requirements_dangling_eof_continuation_is_inventoried() {
    for root in ["six==1.16.0 \\", "six==1.16.0 \\\n", "six==1.16.0 \\\r\n"] {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "requirements.txt", root).await;
        let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
        assert_eq!(
            sorted_pairs(&entries),
            vec![("six".to_string(), "1.16.0".to_string())],
            "{root:?}"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "requirements.txt", "-r dev.txt\n").await;
    write(tmp.path(), "dev.txt", "idna==3.4\nsix==1.16.0 \\\n").await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        sorted_pairs(&entries),
        vec![
            ("idna".to_string(), "3.4".to_string()),
            ("six".to_string(), "1.16.0".to_string()),
        ]
    );
}

/// #721: pip decodes a requirements file by its BOM, so a UTF-16 root
/// file and a UTF-16 include (what Windows PowerShell 5.1's `pip freeze >`
/// writes) are inventoried like their UTF-8 text, on disk and in memory.
#[tokio::test]
async fn requirements_utf16_files_are_inventoried() {
    fn utf16(text: &str, le: bool) -> Vec<u8> {
        let mut out = if le {
            vec![0xFF, 0xFE]
        } else {
            vec![0xFE, 0xFF]
        };
        for unit in text.encode_utf16() {
            out.extend(if le {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        out
    }
    for le in [true, false] {
        let root_bytes = utf16("-r requirements/base.txt\r\nidna==3.7\r\n", le);
        let base_bytes = utf16("six==1.16.0\r\n", !le);
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("requirements")).unwrap();
        std::fs::write(tmp.path().join("requirements.txt"), &root_bytes).unwrap();
        std::fs::write(tmp.path().join("requirements/base.txt"), &base_bytes).unwrap();
        let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
        assert_eq!(
            sorted_pairs(&entries),
            vec![
                ("idna".to_string(), "3.7".to_string()),
                ("six".to_string(), "1.16.0".to_string()),
            ],
            "le={le}: {entries:?}"
        );

        let mut project = MemoryProject::new();
        project.insert("requirements.txt", MemoryEntry::Binary(root_bytes.into()));
        project.insert(
            "requirements/base.txt",
            MemoryEntry::Binary(base_bytes.into()),
        );
        let in_memory = super::pypi::inventory_pypi_locks_in(&ProjectView::Memory(&project))
            .await
            .unwrap();
        assert_eq!(sorted_pairs(&in_memory), sorted_pairs(&entries));
    }
}

/// #1119: with no BOM, pip decodes a requirements file through a PEP 263
/// coding line, so a Latin-1 root file and a Latin-1 include are
/// inventoried on a fresh checkout instead of reading as "no requirements",
/// on disk and in memory.
#[tokio::test]
async fn requirements_pep_263_files_are_inventoried() {
    let latin1 = |pins: &str| {
        let mut bytes = b"# -*- coding: latin-1 -*-\n# Maintainer: Jos\xe9\n".to_vec();
        bytes.extend_from_slice(pins.as_bytes());
        bytes
    };
    for (root_bytes, base_bytes) in [
        // The root file itself.
        (
            latin1("-r requirements/base.txt\nidna==3.7\n"),
            b"six==1.16.0\n".to_vec(),
        ),
        // Only the include.
        (
            b"-r requirements/base.txt\nidna==3.7\n".to_vec(),
            latin1("six==1.16.0\n"),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("requirements")).unwrap();
        std::fs::write(tmp.path().join("requirements.txt"), &root_bytes).unwrap();
        std::fs::write(tmp.path().join("requirements/base.txt"), &base_bytes).unwrap();
        let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
        assert_eq!(
            sorted_pairs(&entries),
            vec![
                ("idna".to_string(), "3.7".to_string()),
                ("six".to_string(), "1.16.0".to_string()),
            ],
            "{entries:?}"
        );

        let mut project = MemoryProject::new();
        project.insert("requirements.txt", MemoryEntry::Binary(root_bytes.into()));
        project.insert(
            "requirements/base.txt",
            MemoryEntry::Binary(base_bytes.into()),
        );
        let in_memory = super::pypi::inventory_pypi_locks_in(&ProjectView::Memory(&project))
            .await
            .unwrap();
        assert_eq!(sorted_pairs(&in_memory), sorted_pairs(&entries));
    }
}

/// pip applies an index option from ANY file of the tree globally, so an
/// `--index-url` inside an include keeps the root file's hashed pins
/// unverifiable too (the `public_index` rule spans the whole tree).
#[tokio::test]
async fn requirements_index_option_in_an_include_spans_the_tree() {
    let sha = "e".repeat(64);
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "requirements.txt",
        &format!("-r private.txt\nsix==1.16.0 --hash=sha256:{sha}\n"),
    )
    .await;
    write(
        tmp.path(),
        "private.txt",
        &format!(
            "--index-url https://pypi.internal.example/simple\nidna==3.7 --hash=sha256:{sha}\n"
        ),
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(entry(&entries, "six").integrity, LockIntegrity::None);
    assert_eq!(entry(&entries, "idna").integrity, LockIntegrity::None);

    // Control: no index option anywhere keeps the digests.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "requirements.txt", "-r public.txt\n").await;
    write(
        tmp.path(),
        "public.txt",
        &format!("idna==3.7 --hash=sha256:{sha}\n"),
    )
    .await;
    let entries = inventory_pypi_locks(tmp.path()).await.unwrap();
    assert_eq!(
        entry(&entries, "idna").integrity,
        LockIntegrity::Sha256AnyOf(vec![sha.clone()])
    );
}

/// REGRESSION (#735): Bun opens `bun.lock` through symlinks, so a
/// dangling `bun.lock` link is absent to it and it installs from the
/// `bun.lockb` beside it (verified with Bun 1.2.23 and 1.3.14:
/// `bun install --frozen-lockfile` installs from the binary lock). The
/// inventory and vendored routing must both pick `bun.lockb` too, instead of losing every package of the live lock.
#[cfg(unix)]
#[tokio::test]
async fn bun_dangling_text_lock_link_leaves_the_binary_lock_live() {
    let bytes = include_bytes!("../../../tests/fixtures/bun-lockb/1.3.14/bun.lockb");
    let mut lock = super::super::bun_lockb::BunLockb::parse(bytes).unwrap();
    let minimist = lock
        .packages()
        .unwrap()
        .into_iter()
        .find(|package| package.name == "minimist")
        .unwrap();
    let rel = ".socket/vendor/npm/11111111-1111-4111-8111-111111111111/minimist-1.2.2.tgz";
    let sri = format!("sha512-{}", "A".repeat(86) + "==");
    lock.set_package(minimist.id, rel, &sri).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(tmp.path().join("bun.lockb"), lock.bytes())
        .await
        .unwrap();
    std::os::unix::fs::symlink("missing-target", tmp.path().join("bun.lock")).unwrap();

    let (entries, diagnoses) = inventory_project_diagnosed(tmp.path()).await;
    assert!(diagnoses.is_empty(), "{diagnoses:?}");
    assert_eq!(
        sorted_pairs(&entries),
        vec![("is-number".into(), "7.0.0".into())],
        "the binary lock's registry packages (minimist is vendored)"
    );
    assert!(super::super::bun_lock::binary_lock_drives(tmp.path()));
    // The hosted engine's view-level answer (disk and snapshot) agrees.
    assert!(!bun_text_lock_drives(&ProjectView::Disk(tmp.path())));
    let snapshot = DiskSnapshot::new(tmp.path());
    assert!(!bun_text_lock_drives(&ProjectView::Snapshot(&snapshot)));
}

/// The #735 control: a `bun.lock` DIRECTORY is not absent to Bun — it
/// opens it, fails to read it and ignores BOTH locks ("warn: Ignoring
/// lockfile", Bun 1.2.23 and 1.3.14). The binary lock is therefore not
/// live; every reader keeps choosing the text lock, whose unreadable read
/// refuses rather than wiring a `bun.lockb` Bun would not install from.
#[tokio::test]
async fn bun_text_lock_directory_still_shadows_the_binary_lock() {
    let bytes = include_bytes!("../../../tests/fixtures/bun-lockb/1.3.14/bun.lockb");
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(tmp.path().join("bun.lockb"), bytes)
        .await
        .unwrap();
    tokio::fs::create_dir(tmp.path().join("bun.lock"))
        .await
        .unwrap();

    let (entries, _) = inventory_project_diagnosed(tmp.path()).await;
    assert!(entries.is_empty(), "{entries:?}");
    assert!(!super::super::bun_lock::binary_lock_drives(tmp.path()));
    assert!(bun_text_lock_drives(&ProjectView::Disk(tmp.path())));
}

/// The #735 errno control: Bun falls back to `bun.lockb` only when opening
/// `bun.lock` fails with ENOENT. A self-referencing link fails with ELOOP
/// and a link through a regular file with ENOTDIR; Bun then prints
/// "Ignoring lockfile" and installs from NEITHER lock (Bun 1.2.23 and
/// 1.3.14). So the text lock keeps shadowing the binary one and nothing is
/// inventoried from a `bun.lockb` Bun would not install from.
#[cfg(unix)]
#[tokio::test]
async fn bun_text_lock_link_failing_with_other_errno_still_shadows_the_binary_lock() {
    let bytes = include_bytes!("../../../tests/fixtures/bun-lockb/1.3.14/bun.lockb");
    for target in ["bun.lock", "package.json/x"] {
        let tmp = tempfile::tempdir().unwrap();
        tokio::fs::write(tmp.path().join("bun.lockb"), bytes)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("package.json"), "{}")
            .await
            .unwrap();
        std::os::unix::fs::symlink(target, tmp.path().join("bun.lock")).unwrap();

        let (entries, _) = inventory_project_diagnosed(tmp.path()).await;
        assert!(entries.is_empty(), "{target}: {entries:?}");
        assert!(
            !super::super::bun_lock::binary_lock_drives(tmp.path()),
            "{target}"
        );
        assert!(
            bun_text_lock_drives(&ProjectView::Disk(tmp.path())),
            "{target}"
        );
        let snapshot = DiskSnapshot::new(tmp.path());
        assert!(
            bun_text_lock_drives(&ProjectView::Snapshot(&snapshot)),
            "{target}"
        );
    }
}

#[tokio::test]
async fn lookup_matches_by_purl_identity() {
    let entry = |ecosystem: &'static str, name: &str, version: &str| LockfileEntry {
        ecosystem,
        source_kind: SourceKind::Unspecified,
        pnpm_env: false,
        name: name.into(),
        version: version.into(),
        purl: format!("pkg:{ecosystem}/{name}@{version}"),
        resolved: None,
        integrity: LockIntegrity::None,
    };
    let entries = vec![
        entry("composer", "psr/log", "3.0.2"),
        entry("pypi", "typing-extensions", "4.12.2"),
    ];
    // The API pads composer releases and may spell a PyPI name either way.
    assert!(lookup(&entries, "pkg:composer/psr/log@3.0.2.0").is_some());
    assert!(lookup(&entries, "pkg:composer/Psr/Log@v3.0.2").is_some());
    assert!(lookup(&entries, "pkg:composer/psr/log@3.0.3").is_none());
    assert!(lookup(&entries, "pkg:pypi/typing_extensions@4.12.2").is_some());
}

#[test]
fn unsupported_layout_warnings_rewrites_known_codes_and_forwards_unknown_ones() {
    let layout = |code: &'static str| UnsupportedNpmLayout {
        code,
        detail: "probe detail text".to_string(),
    };
    let warnings = unsupported_layout_warnings(&[
        layout("vendor_yarn_berry_unsupported"),
        layout("vendor_pnpm_pnp_unsupported"),
        layout("vendor_future_layout_unsupported"),
    ]);
    let codes: Vec<&str> = warnings.iter().map(|(code, _)| code.as_str()).collect();
    assert_eq!(
        codes,
        [
            "yarn_pnp_unsupported",
            "pnpm_pnp_unsupported",
            "vendor_future_layout_unsupported"
        ]
    );
    // Known codes get scan's phrasing; an unknown one keeps the probe's.
    assert_ne!(warnings[0].1, "probe detail text");
    assert_ne!(warnings[1].1, "probe detail text");
    assert_eq!(warnings[2].1, "probe detail text");
}

/// The guard that keeps Socket's PATCHED bytes from ever standing in for a
/// pristine upstream artifact. This inventory (and [`recover_lock_entry`])
/// lists a Socket-hosted entry as the package it replaces, with the hosted
/// artifact's URL as `resolved` and the patched artifact's hash as
/// `integrity` (composer's dist sha1, a gem's CHECKSUMS sha256, an npm
/// hosted tarball's SRI). That is safe only because no code downloads
/// what a lock pins:
///
/// * the vendored backends and `repair` take their bytes from the patch
///   service by patch uuid (`vendor::service_fetch::fetch_verified_archive`),
///   verified against the service's own digest;
/// * `recover_lock_entry`'s one production caller is
///   `vendor::refusals::pristine_fetch_is_verifiable`, a yes/no gate on
///   which lock-text refusals to report; it fetches nothing (the CLI has
///   no reference at all, and pins that side);
/// * the only registry downloads are the hosted → vendored takeover's
///   upstream restore (`patch::redirect::upstream::client`), which
///   re-resolves the entry from the registry's own metadata and never
///   reads the hosted pin's URL or hash, the JVM backend's Maven
///   Central fetches (`maven_repo`, `jvm_jar`), whose URLs are built from
///   coordinates and checked against the upstream checksum files, the
///   gem refresh after a hosted unwind (`patch::gem_refresh`), which
///   fetches `<rubygems base>/gems/<name>-<version>.gem`, a URL built from
///   the gem's name and version, and uses the bytes only when their sha256
///   is the one the restore re-pinned from the registry's compact index
///   (`upstream::gem::upstream_archive`); a lock still on its hosted entry
///   yields no URL at all; and the source gem an agent-mode native
///   extension is rebuilt from (`patch::gem_source`), with the gems its
///   build lacks: `<rubygems base>/gems/<name>-<version>.gem` and
///   `<rubygems base>/info/<name>`, URLs built from the installed gem's
///   name and version (a build dependency's from the name the source gem's
///   own metadata gives), with the bytes used only when their sha256 is
///   the one the registry's compact index records. That module reads the
///   lock for one thing, to withhold the download: a gem the lock resolves
///   from any other source (a Socket-hosted entry among them) is fetched
///   from nowhere. The lock's `remote:` and `CHECKSUMS` never become a URL
///   or an expected hash.
///
/// The gem downloads (the refresh, the source gem and its build's gems)
/// are installed or built as fetched, so they and the compact index
/// checksum they are verified against (`UpstreamClient::rubygems_sha256`)
/// go through `registry_fetch::SecureRegistryClient`: the same `download`,
/// refused unless the URL is `https` or plain `http` to this machine, with
/// no redirect followed out of `https`. Its method is named `download`
/// too, so a new caller of it is a reference this check sees.
///
/// [`PINNED_REFERENCES`] lists every production reference to those three
/// functions in this crate, by file and line text. What the check catches:
/// any new reference by name — a call through any path, a method call, a
/// `use` (an alias must name the original once), a re-export, or the
/// function passed as a value — in any file, allowlisted or not. What it
/// does not: a call reached through a function value or wrapper an
/// existing pinned line already hands out (a new caller of
/// `upstream::client`'s own methods, say), code generated by a macro, and
/// an edit that keeps a pinned line's text while changing what feeds it.
/// Those stay a review matter: read the pristine source from the
/// registry, never from a lock entry that might be Socket-hosted.
const PINNED_REFERENCES: &[(&str, &str, &str)] = &[
    // `SecureRegistryClient::download`: the one `download` behind every
    // gem that is installed or built as fetched, and behind its checksum.
    (
        "vendor/registry_fetch.rs",
        "download",
        "download(client, url.as_str()).await",
    ),
    (
        "patch/gem_refresh.rs",
        "download",
        "Source::Registry(registry) => registry.download(url).await,",
    ),
    // The source gem of a native-extension rebuild, and a gem its build
    // lacks: the registry's compact index document, then the archive it
    // names by sha256 (`GemSource::get`, the module's one request). Never
    // a URL or a hash out of the lock.
    (
        "patch/gem_source.rs",
        "download",
        "registry.download(url).await",
    ),
    // `rubygems_sha256`: the compact index document of the gem's name.
    (
        "patch/redirect/upstream/client.rs",
        "download",
        "registry.download(&url).await?",
    ),
    (
        "patch/redirect/upstream/client.rs",
        "download",
        "crate::vendor::registry_fetch::download(&self.http, url).await",
    ),
    (
        "patch/redirect/upstream/client.rs",
        "download",
        "let bytes = self.download(&dist.tarball).await?;",
    ),
    (
        "patch/redirect/upstream/client.rs",
        "download",
        "let zip = self.download(&format!(\"{base}.zip\")).await?;",
    ),
    (
        "patch/redirect/upstream/client.rs",
        "download",
        "let go_mod = self.download(&format!(\"{base}.mod\")).await?;",
    ),
    (
        "patch/redirect/upstream/client.rs",
        "download",
        "let bytes = self.download(&url).await?;",
    ),
    // `get_text`: registry metadata documents.
    (
        "patch/redirect/upstream/client.rs",
        "download",
        "let bytes = self.download(url).await?;",
    ),
    // The self-update's own `download` module and timeout field (name
    // collisions: it fetches socket-patch's release binary, no lock pin).
    (
        "update/download.rs",
        "download",
        ".timeout(timeouts.download)",
    ),
    ("update/mod.rs", "download", "pub mod download;"),
    (
        "update/mod.rs",
        "download",
        "download::sweep_stale_stages(dest_dir);",
    ),
    (
        "update/mod.rs",
        "download",
        "let staged = download::download_and_stage(",
    ),
    ("update/release.rs", "download", "pub download: Duration,"),
    (
        "update/release.rs",
        "download",
        "download: Duration::from_secs(300),",
    ),
    ("update/release.rs", "download", "download: budget,"),
    (
        "patch/jvm_jar.rs",
        "fetch_registry_bytes",
        "let bytes = crate::vendor::maven_repo::fetch_registry_bytes(",
    ),
    (
        "vendor/maven_repo.rs",
        "fetch_registry_bytes",
        "match fetch_registry_bytes(&url, super::registry_fetch::MAX_DOWNLOAD_BYTES).await {",
    ),
    (
        "vendor/maven_repo.rs",
        "fetch_registry_bytes",
        "let bytes = fetch_registry_bytes(",
    ),
    (
        "vendor/maven_repo.rs",
        "fetch_registry_bytes",
        "fetch_registry_bytes(url, MAX_POM_BYTES as u64).await",
    ),
    (
        "vendor/maven_repo.rs",
        "fetch_registry_bytes",
        "let upstream = fetch_registry_bytes(&url, super::registry_fetch::MAX_DOWNLOAD_BYTES).await;",
    ),
    (
        "vendor/lock_inventory/mod.rs",
        "recover_lock_entry",
        "pub use self::recover::recover_lock_entry;",
    ),
    (
        "vendor/refusals.rs",
        "recover_lock_entry",
        "Some(le) => lock_inventory::recover_lock_entry(project_root, le)",
    ),
];

#[test]
fn lock_pinned_locations_never_drive_a_download() {
    use crate::vendor::test_support::production_sources::{production_sources, references};
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found: Vec<(String, &str, String)> = Vec::new();
    for file in production_sources(&src) {
        let code = file.code();
        let lines: Vec<&str> = file.text.lines().collect();
        for name in ["download", "fetch_registry_bytes", "recover_lock_entry"] {
            for (line, _) in references(&code, name) {
                found.push((file.rel.clone(), name, lines[line - 1].trim().to_string()));
            }
        }
    }
    found.sort();
    let mut expected: Vec<(String, &str, String)> = PINNED_REFERENCES
        .iter()
        .map(|(rel, name, line)| (rel.to_string(), *name, line.to_string()))
        .collect();
    expected.sort();
    assert_eq!(
        found, expected,
        "a production reference to a registry download or to `recover_lock_entry` was added, \
         removed or changed. A download must never take its URL or hash from a lock entry, \
         which may be Socket-hosted (patched bytes); re-check the site against this test's \
         docs, then update PINNED_REFERENCES"
    );
}
