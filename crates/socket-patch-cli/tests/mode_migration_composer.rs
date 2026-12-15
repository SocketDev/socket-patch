//! Composer vendored → hosted mode takeover (#536): `scan --mode hosted`
//! and `get <uuid> --mode hosted` over a project socket-patch itself
//! vendored must revert its own vendored `composer.lock` entry (the per-purl
//! `vendor --revert` machinery) and then redirect, leaving the project
//! FULLY hosted: the same lock a direct hosted scan writes, which `rollback`
//! can restore from packagist. Before the fix the takeover gate omitted
//! `pkg:composer/`, so the hosted rewriter edited the vendored entry in
//! place and kept the patch-uuid `dist.reference`; `rollback` then refused
//! ("packagist now serves …") and the vendored copy and ledger entry were
//! orphaned.
//!
//! Hermetic: the vendored copy is built from the staged manifest, and the
//! patch API and packagist are wiremocks.

#[path = "common/hermetic.rs"]
mod hermetic;
#[path = "prebuilt_common/mod.rs"]
mod prebuilt_common;

use std::path::Path;

use base64::Engine as _;
use serde_json::{json, Value};
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: &str = "test-org";
const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
const PURL: &str = "pkg:composer/psr/log@3.0.2";
const FILE: &str = "src/LoggerInterface.php";
const ORIGINAL: &[u8] = b"<?php\nnamespace Psr\\Log;\ninterface LoggerInterface {}\n";
const PATCHED: &[u8] =
    b"<?php\nnamespace Psr\\Log;\ninterface LoggerInterface {}\n// SOCKET-PATCH-TAKEOVER\n";
const REFERENCE: &str = "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3";
const SHA1: &str = "40b75d18c1b1ba0bd9fc0e8b51b1b44b1d5e8d7f";

/// A packagist-origin lock, as `composer update` writes it.
fn original_lock() -> String {
    format!(
        r#"{{
    "_readme": [
        "This file locks the dependencies of your project to a known state"
    ],
    "content-hash": "abc123def456abc123def456abc1",
    "packages": [
        {{
            "name": "psr/log",
            "version": "3.0.2",
            "source": {{
                "type": "git",
                "url": "https://github.com/php-fig/log.git",
                "reference": "{REFERENCE}"
            }},
            "dist": {{
                "type": "zip",
                "url": "https://api.github.com/repos/php-fig/log/zipball/{REFERENCE}",
                "reference": "{REFERENCE}",
                "shasum": ""
            }},
            "type": "library",
            "notification-url": "https://packagist.org/downloads/"
        }}
    ],
    "packages-dev": [],
    "plugin-api-version": "2.6.0"
}}
"#
    )
}

fn write_project(root: &Path) {
    std::fs::create_dir_all(root).unwrap();
    std::fs::write(
        root.join("composer.json"),
        "{\n    \"require\": {\n        \"psr/log\": \"3.0.2\"\n    }\n}\n",
    )
    .unwrap();
    let installed = root.join("vendor/composer");
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::write(
        installed.join("installed.json"),
        r#"{ "packages": [ { "name": "psr/log", "version": "3.0.2", "version_normalized": "3.0.2.0" } ] }
"#,
    )
    .unwrap();
    let pkg = root.join("vendor/psr/log");
    std::fs::create_dir_all(pkg.join("src")).unwrap();
    std::fs::write(pkg.join(FILE), ORIGINAL).unwrap();
    std::fs::write(root.join("composer.lock"), original_lock()).unwrap();
}

/// `.socket/manifest.json` + the after-hash blob, so `vendor` runs offline.
fn stage_manifest(root: &Path) {
    let after = compute_git_sha256_from_bytes(PATCHED);
    let socket = root.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let manifest = json!({ "patches": { PURL: {
        "uuid": UUID,
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": { FILE: {
            "beforeHash": compute_git_sha256_from_bytes(ORIGINAL),
            "afterHash": after,
        }},
        "vulnerabilities": {},
        "description": "x", "license": "MIT", "tier": "free",
    }}});
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(after), PATCHED).unwrap();
}

/// The hosted archive URL the grant names.
fn hosted_url(server: &MockServer) -> String {
    format!(
        "{}/patch/composer/psr/log/3.0.2/33333333-3333-4333-8333-333333333333/{UUID}/log-3.0.2.zip",
        server.uri()
    )
}

/// The patch API (discovery, view, the hosted grant) and packagist's p2
/// metadata for psr/log, which hosted `rollback` restores the entry from.
async fn mount_api(server: &MockServer) {
    mount_patch(server, UUID, PURL, PATCHED, 5).await;
}

/// The view of patch `uuid`, whose record names the release `record_purl`
/// and whose patched `FILE` is `patched`.
fn patch_view(uuid: &str, record_purl: &str, patched: &[u8]) -> Value {
    json!({
        "uuid": uuid,
        "purl": record_purl,
        "publishedAt": "2026-01-01T00:00:00Z",
        "files": {
            format!("package/{FILE}"): {
                "beforeHash": compute_git_sha256_from_bytes(ORIGINAL),
                "afterHash": compute_git_sha256_from_bytes(patched),
                "blobContent": base64::engine::general_purpose::STANDARD.encode(patched),
            }
        },
        "vulnerabilities": {},
        "description": "x", "license": "MIT", "tier": "free"
    })
}

/// [`mount_api`] for patch `uuid`, every record of it naming the release
/// `record_purl`. Discovery answers the purl the crawler asked about, as
/// the service does. Of two patches mounted on one server, discovery
/// answers the one with the lower `priority`.
async fn mount_patch(
    server: &MockServer,
    uuid: &str,
    record_purl: &str,
    patched: &[u8],
    priority: u8,
) {
    let url = hosted_url(server);
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{ "purl": PURL, "patches": [{
                "uuid": uuid, "purl": record_purl, "tier": "free", "cveIds": [], "ghsaIds": [],
                "severity": "high", "title": "composer takeover fixture"
            }]}],
            "canAccessPaidPatches": false,
        })))
        .with_priority(priority)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "patches": [{
                "uuid": uuid, "purl": record_purl, "publishedAt": "2026-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .with_priority(priority)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(patch_view(
            uuid,
            record_purl,
            patched,
        )))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": { uuid: {
                "status": "granted", "url": url, "purl": record_purl,
                "artifacts": [{ "kind": "tarball", "url": url,
                                "integrity": { "sha1": SHA1 } }],
                "registryOverride": null
            }}
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/p2/psr/log.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": { "psr/log": [{
                "name": "psr/log",
                "version": "3.0.2",
                "version_normalized": "3.0.2.0",
                "source": {
                    "type": "git",
                    "url": "https://github.com/php-fig/log.git",
                    "reference": REFERENCE
                },
                "dist": {
                    "type": "zip",
                    "url": format!("https://api.github.com/repos/php-fig/log/zipball/{REFERENCE}"),
                    "reference": REFERENCE,
                    "shasum": ""
                },
                "type": "library"
            }]}
        })))
        .mount(server)
        .await;
}

fn run_json(root: &Path, args: &[&str], server: &MockServer) -> (i32, Value) {
    let mut command = hermetic::binary_command();
    let _fixture = prebuilt_common::prepare_command(&mut command, root, args, &[]);
    let out = command
        .args(["--json", "--cwd", root.to_str().unwrap()])
        .env("SOCKET_PACKAGIST_URL", server.uri())
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let env: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "{args:?} --json must emit JSON: {e}\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), env)
}

fn api_args(uri: &str) -> Vec<&str> {
    vec![
        "--yes",
        "--api-url",
        uri,
        "--org",
        ORG,
        "--api-token",
        "fake",
        "--patch-server-url",
        uri,
    ]
}

fn scan_hosted_args(uri: &str) -> Vec<&str> {
    let mut args = vec!["scan", "--mode", "hosted"];
    args.extend(api_args(uri));
    args
}

fn get_hosted_args(uri: &str) -> Vec<&str> {
    let mut args = vec!["get", UUID, "--mode", "hosted"];
    args.extend(api_args(uri));
    args
}

/// The lock a direct hosted scan of the untouched project writes: what the
/// takeover must converge on.
async fn direct_hosted_lock(server: &MockServer, base: &Path) -> String {
    let root = base.join("direct");
    write_project(&root);
    let (code, env) = run_json(&root, &scan_hosted_args(&server.uri()), server);
    assert_eq!(code, 0, "direct hosted scan: {env:#}");
    std::fs::read_to_string(root.join("composer.lock")).unwrap()
}

/// Vendor `root`, run `hosted` (a `scan` or `get` invocation) over it, and
/// check the takeover: the vendored wiring is reverted first, the lock is
/// the direct hosted scan's, the vendored copy and ledger entry are gone,
/// and `rollback` restores the original packagist entry.
async fn assert_vendored_to_hosted(hosted: fn(&str) -> Vec<&str>) {
    let server = MockServer::start().await;
    mount_api(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let expected = direct_hosted_lock(&server, tmp.path()).await;
    assert!(expected.contains(&hosted_url(&server)), "{expected}");

    let root = tmp.path().join("proj");
    write_project(&root);
    stage_manifest(&root);
    let (code, env) = run_json(&root, &["vendor", "--offline"], &server);
    assert_eq!(code, 0, "vendor: {env:#}");
    let vendored = std::fs::read_to_string(root.join("composer.lock")).unwrap();
    assert!(
        vendored.contains(&format!(".socket/vendor/composer/{UUID}/")),
        "vendored first:\n{vendored}"
    );

    let uri = server.uri();
    let (code, env) = run_json(&root, &hosted(&uri), &server);
    assert_eq!(code, 0, "hosted over the vendored project: {env:#}");
    assert!(
        env.to_string()
            .contains("redirect_takeover_reverted_vendored"),
        "the takeover is surfaced: {env:#}"
    );
    let lock = std::fs::read_to_string(root.join("composer.lock")).unwrap();
    assert_eq!(
        lock, expected,
        "the takeover writes the same lock as a direct hosted scan \
         (upstream dist.reference, no vendored transport-options)"
    );
    assert!(
        !root
            .join(format!(".socket/vendor/composer/{UUID}"))
            .exists(),
        "the vendored copy is reclaimed"
    );
    let state = std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap_or_default();
    assert!(
        !state.contains(PURL) && !state.contains("psr/log"),
        "the vendored ledger entry is removed: {state}"
    );

    let (code, env) = run_json(
        &root,
        &["rollback", "--yes", "--patch-server-url", &uri],
        &server,
    );
    assert_eq!(code, 0, "rollback of the hosted pin: {env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("composer.lock")).unwrap(),
        original_lock(),
        "rollback restores the packagist entry"
    );
}

#[tokio::test]
async fn scan_hosted_takes_over_a_vendored_composer_package() {
    assert_vendored_to_hosted(scan_hosted_args).await;
}

#[tokio::test]
async fn get_hosted_takes_over_a_vendored_composer_package() {
    assert_vendored_to_hosted(get_hosted_args).await;
}

/// With the vendored ledger lost, the takeover cannot revert the entry, so
/// the composer.lock rewriter must leave socket-patch's vendored entry
/// alone rather than repoint it in place with the patch-uuid
/// `dist.reference` (#536).
#[tokio::test]
async fn scan_hosted_leaves_a_vendored_entry_without_a_ledger_alone() {
    let server = MockServer::start().await;
    mount_api(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("proj");
    write_project(&root);
    stage_manifest(&root);
    let (code, env) = run_json(&root, &["vendor", "--offline"], &server);
    assert_eq!(code, 0, "vendor: {env:#}");
    std::fs::remove_file(root.join(".socket/vendor/state.json")).unwrap();
    let vendored = std::fs::read_to_string(root.join("composer.lock")).unwrap();

    let (code, env) = run_json(&root, &scan_hosted_args(&server.uri()), &server);
    assert_eq!(code, 0, "{env:#}");
    assert!(
        env.to_string().contains("redirect_composer_vendored_entry"),
        "{env:#}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("composer.lock")).unwrap(),
        vendored,
        "the vendored entry is left byte-identical"
    );
}

// ── The eject, then a vendored scan (#2822, #2828) ────────────────────

/// The release as the patch service names it, in Composer's padded form;
/// `composer.lock` says `3.0.2`.
const PADDED: &str = "pkg:composer/psr/log@3.0.2.0";
const UUID_NEWER: &str = "bbbbbbbb-2222-4222-8222-222222222222";
const PATCHED_NEWER: &[u8] =
    b"<?php\nnamespace Psr\\Log;\ninterface LoggerInterface {}\n// SOCKET-PATCH-NEWER\n";

/// `scan --mode vendored`, with `more` flags.
fn scan_vendored_args<'a>(uri: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["scan", "--mode", "vendored", "--vendor-url", uri];
    args.extend(more);
    args.extend(api_args(uri));
    args
}

/// A hosted psr/log project that `socket-patch vendor` has moved into the
/// repository (the eject), with the service naming the release [`PADDED`].
async fn ejected_project(server: &MockServer, base: &Path) -> std::path::PathBuf {
    let root = base.join("proj");
    write_project(&root);
    mount_patch(server, UUID, PADDED, PATCHED, 5).await;
    let uri = server.uri();
    let (code, env) = run_json(&root, &scan_hosted_args(&uri), server);
    assert_eq!(code, 0, "hosted scan: {env:#}");
    let hosted = std::fs::read_to_string(root.join("composer.lock")).unwrap();
    assert!(
        hosted.contains(&hosted_url(server)),
        "hosted first:\n{hosted}"
    );
    // The service's prebuilt artifact of the patch, which the eject vendors.
    prebuilt_common::mount_view(server, &patch_view(UUID, PADDED, PATCHED), None).await;
    let mut eject = vec!["vendor"];
    eject.extend(api_args(&uri));
    let (code, env) = run_json(&root, &eject, server);
    assert_eq!(code, 0, "the eject: {env:#}");
    root
}

/// Rewrite an ejected project into what the eject left before it filed a
/// record under the purl its patch names: the ledger entry, the vendored
/// copy and the lock's path, all under the lock's spelling of the release.
/// Projects ejected by an earlier release hold this state.
fn as_ejected_by_an_earlier_release(root: &Path) {
    // A build from before the fix leaves this state itself.
    if ledger(root) == [(PURL.to_string(), UUID.to_string())] {
        return;
    }
    let copies = root.join(format!(".socket/vendor/composer/{UUID}/psr"));
    std::fs::rename(copies.join("log@3.0.2.0"), copies.join("log@3.0.2")).unwrap();
    for rel in [".socket/vendor/state.json", "composer.lock"] {
        let text = std::fs::read_to_string(root.join(rel)).unwrap();
        assert!(text.contains("psr/log@3.0.2.0"), "{rel}:\n{text}");
        std::fs::write(
            root.join(rel),
            text.replace("psr/log@3.0.2.0", "psr/log@3.0.2"),
        )
        .unwrap();
    }
    assert_eq!(ledger(root), [(PURL.to_string(), UUID.to_string())]);
}

/// `(key, patch uuid)` of every vendor ledger entry, sorted.
fn ledger(root: &Path) -> Vec<(String, String)> {
    let Ok(bytes) = std::fs::read(root.join(".socket/vendor/state.json")) else {
        return Vec::new();
    };
    let state: Value = serde_json::from_slice(&bytes).unwrap();
    let mut entries: Vec<(String, String)> = state["entries"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, entry)| (key.clone(), entry["uuid"].as_str().unwrap().to_string()))
        .collect();
    entries.sort();
    entries
}

/// The project holds psr/log vendored at patch `uuid`, once: one ledger
/// entry, a lock entry that installs the committed copy holding `patched`,
/// and a `vendor --check` that passes.
fn assert_vendored_once(root: &Path, server: &MockServer, uuid: &str, patched: &[u8], tag: &str) {
    let entries = ledger(root);
    assert_eq!(
        entries
            .iter()
            .map(|(_, uuid)| uuid.as_str())
            .collect::<Vec<_>>(),
        [uuid],
        "{tag}: one ledger entry, of this patch: {entries:?}"
    );
    let text = std::fs::read_to_string(root.join("composer.lock")).unwrap();
    let lock: Value = serde_json::from_str(&text).unwrap();
    let dist = lock["packages"][0]["dist"]["url"].as_str().unwrap();
    assert!(
        dist.starts_with(&format!(".socket/vendor/composer/{uuid}/")),
        "{tag}: composer.lock installs the vendored copy:\n{text}"
    );
    assert_eq!(
        std::fs::read(root.join(dist).join(FILE)).ok().as_deref(),
        Some(patched),
        "{tag}: the copy composer.lock installs holds the patch"
    );
    let mut check = vec!["vendor", "--check"];
    let uri = server.uri();
    check.extend(api_args(&uri));
    let (code, env) = run_json(root, &check, server);
    assert_eq!(code, 0, "{tag}: vendor --check: {env:#}");
}

/// #2828: the eject filed its ledger entry under the lock's spelling of
/// the release (`3.0.2`), and the next vendored scan vendored the package
/// again under the patch's (`3.0.2.0`), beside it. The scan's `--prune`
/// then reverted the first entry: it put the registry entry back in
/// `composer.lock` and removed the directory both copies were in, while
/// the run printed "Patched 1 package" and exited 0.
#[tokio::test]
async fn a_prune_after_the_eject_keeps_a_padded_release_vendored() {
    for (tag, earlier) in [
        ("ejected now", false),
        ("ejected by an earlier release", true),
    ] {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let root = ejected_project(&server, tmp.path()).await;
        if earlier {
            as_ejected_by_an_earlier_release(&root);
        }
        assert_vendored_once(&root, &server, UUID, PATCHED, tag);

        let uri = server.uri();
        let (code, env) = run_json(&root, &scan_vendored_args(&uri, &["--prune"]), &server);
        assert_eq!(code, 0, "{tag}: scan --mode vendored --prune: {env:#}");
        assert_vendored_once(&root, &server, UUID, PATCHED, tag);
        assert!(
            !env.to_string().contains("vendor_reverted"),
            "{tag}: the prune reverts nothing: {env:#}"
        );
    }
}

/// #2828: a newer patch after the eject left two ledger entries, the
/// eject's and the scan's, and every undo then failed: only the eject's
/// entry held the registry `dist` to put back, and the first failed undo
/// dropped it.
#[tokio::test]
async fn a_newer_patch_after_the_eject_replaces_its_entry_and_rollback_restores_the_lock() {
    for (tag, earlier) in [
        ("ejected now", false),
        ("ejected by an earlier release", true),
    ] {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let root = ejected_project(&server, tmp.path()).await;
        if earlier {
            as_ejected_by_an_earlier_release(&root);
        }

        mount_patch(&server, UUID_NEWER, PADDED, PATCHED_NEWER, 1).await;
        let newer = patch_view(UUID_NEWER, PADDED, PATCHED_NEWER);
        prebuilt_common::mount_view(&server, &newer, None).await;
        let uri = server.uri();
        let (code, env) = run_json(&root, &scan_vendored_args(&uri, &[]), &server);
        assert_eq!(
            code, 0,
            "{tag}: scan --mode vendored at the newer patch: {env:#}"
        );
        assert_vendored_once(&root, &server, UUID_NEWER, PATCHED_NEWER, tag);
        assert!(
            !root
                .join(format!(".socket/vendor/composer/{UUID}"))
                .exists(),
            "{tag}: the first patch's copy is swept"
        );

        let (code, env) = run_json(
            &root,
            &["rollback", "--yes", "--patch-server-url", &uri],
            &server,
        );
        assert_eq!(code, 0, "{tag}: rollback: {env:#}");
        assert_eq!(
            std::fs::read_to_string(root.join("composer.lock")).unwrap(),
            original_lock(),
            "{tag}: rollback restores the registry entry byte for byte"
        );
        assert_eq!(ledger(&root), [], "{tag}: no ledger entry is left");
    }
}

/// Copy the files under `from` that `to` lacks.
fn copy_missing(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        if src.is_dir() {
            copy_missing(&src, &dst);
        } else if !dst.exists() {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

/// Run `scan --mode vendored` over a project in the state of
/// [`as_ejected_by_an_earlier_release`] and leave what that scan left
/// before a vendored write replaced an entry under another spelling: the
/// eject's entry and its copy still there, beside the scan's entry, which
/// holds no pre-vendor original (only the eject's entry has the registry
/// `dist`). Projects that scanned after their eject on an earlier release
/// hold this state.
fn as_scanned_by_an_earlier_release(root: &Path, server: &MockServer) {
    let state_path = root.join(".socket/vendor/state.json");
    let read =
        || -> Value { serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap() };
    let ejected = read()["entries"][PURL].clone();
    assert!(ejected.is_object(), "the eject's entry: {:#}", read());
    let dir = root.join(format!(".socket/vendor/composer/{UUID}"));
    let saved = tempfile::tempdir().unwrap();
    copy_missing(&dir, saved.path());

    let uri = server.uri();
    let (code, env) = run_json(root, &scan_vendored_args(&uri, &[]), server);
    assert_eq!(code, 0, "scan --mode vendored: {env:#}");

    copy_missing(saved.path(), &dir);
    let mut state = read();
    let entries = state["entries"].as_object_mut().unwrap();
    for wiring in entries[PADDED]["wiring"].as_array_mut().unwrap() {
        wiring.as_object_mut().unwrap().remove("original");
    }
    entries.insert(PURL.to_string(), ejected);
    std::fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
}

/// #2828: a project that ran a vendored scan after its eject on an earlier
/// release already holds two entries of the package. A scan that finds the
/// package in sync folds the eject's entry into the one in force, so its
/// `--prune` no longer reverts the entry nothing wires (which put the
/// registry entry back in `composer.lock` and, with both copies under one
/// patch uuid, removed the copy the lock installs), and `rollback` has the
/// registry `dist` to restore.
#[tokio::test]
async fn a_scan_folds_the_two_entries_an_earlier_release_left() {
    for (tag, newer) in [("the same patch", false), ("a newer patch", true)] {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let root = ejected_project(&server, tmp.path()).await;
        as_ejected_by_an_earlier_release(&root);
        let (uuid, patched) = if newer {
            mount_patch(&server, UUID_NEWER, PADDED, PATCHED_NEWER, 1).await;
            let view = patch_view(UUID_NEWER, PADDED, PATCHED_NEWER);
            prebuilt_common::mount_view(&server, &view, None).await;
            (UUID_NEWER, PATCHED_NEWER)
        } else {
            (UUID, PATCHED)
        };
        as_scanned_by_an_earlier_release(&root, &server);
        assert_eq!(
            ledger(&root),
            [
                (PURL.to_string(), UUID.to_string()),
                (PADDED.to_string(), uuid.to_string())
            ],
            "{tag}: the two entries an earlier release left"
        );

        let uri = server.uri();
        let (code, env) = run_json(&root, &scan_vendored_args(&uri, &["--prune"]), &server);
        assert_eq!(code, 0, "{tag}: scan --mode vendored --prune: {env:#}");
        assert_vendored_once(&root, &server, uuid, patched, tag);
        assert!(
            !env.to_string().contains("vendor_reverted"),
            "{tag}: the prune reverts nothing: {env:#}"
        );
        assert_eq!(
            root.join(format!(".socket/vendor/composer/{UUID}"))
                .exists(),
            !newer,
            "{tag}: the directory of a patch no entry names is swept"
        );

        let (code, env) = run_json(
            &root,
            &["rollback", "--yes", "--patch-server-url", &uri],
            &server,
        );
        assert_eq!(code, 0, "{tag}: rollback: {env:#}");
        assert_eq!(
            std::fs::read_to_string(root.join("composer.lock")).unwrap(),
            original_lock(),
            "{tag}: rollback restores the registry entry byte for byte"
        );
        assert_eq!(ledger(&root), [], "{tag}: no ledger entry is left");
    }
}
