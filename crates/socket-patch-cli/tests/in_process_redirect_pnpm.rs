//! In-process tests for `socket-patch scan --mode hosted` against a pnpm
//! (lockfileVersion 9.0) ROOT lock — the pnpm counterpart of the npm legs in
//! `tests/in_process_redirect.rs`. Mocks the API (discovery + reference +
//! view) via wiremock, lays down a pnpm project whose only lockfile is a root
//! `pnpm-lock.yaml`, runs the redirect, and asserts the patched package's
//! `resolution:` was spliced to `{integrity: sha512-<patched>, tarball:
//! <hosted url>}` (the shape the shared golden `npm/pnpm` fixture pins) — and,
//! v5, that no redirect ledger is written: `rollback` restores the upstream
//! entry from the (mocked) npm registry instead.
//!
//! `in_process_redirect.rs` covers pnpm ONLY through the Rush nested-lock
//! path; these tests pin the plain single-project pnpm root-lock rewrite plus
//! its idempotency and the `--vex` `(redirected)` attestation.

use serial_test::serial;
use socket_patch_cli::commands::rollback::{self, RollbackArgs};
use socket_patch_cli::commands::scan::{run, ScanArgs, ScanMode};
use std::path::Path;

#[path = "common/hermetic.rs"]
mod hermetic;
#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: &str = "test-org";
const NAME: &str = "in-proc-redirect-pnpm";
const VERSION: &str = "1.0.0";
const PURL: &str = "pkg:npm/in-proc-redirect-pnpm@1.0.0";
const UUID: &str = "11111111-1111-4111-8111-111111111111";
const HOSTED_URL: &str = "https://patch.test/patch/npm/in-proc-redirect-pnpm/1.0.0/22222222-2222-4222-8222-222222222222/11111111-1111-4111-8111-111111111111/in-proc-redirect-pnpm-1.0.0.tgz";
const PATCHED_SHA512: &str = "sha512-PATCHEDpatchedPATCHEDpatched0123456789==";
const UPSTREAM_SHA512: &str = "sha512-UPSTREAMupstream==";
const GHSA: &str = "GHSA-rdir-pnpm-bbbb";

fn assert_no_ledger(root: &Path) {
    assert!(
        !root.join(".socket/vendor/redirect-state.json").exists(),
        "v5 hosted mode writes no redirect ledger"
    );
}

/// In-process `rollback` of the hosted pin: the mock patch host is named by
/// `--patch-server-url` (so discovery finds the pin) and the upstream restore
/// re-resolves `NAME@VERSION` from a mocked npm registry serving
/// `UPSTREAM_SHA512`.
async fn rollback_hosted(cwd: &Path, server: &MockServer) -> i32 {
    mock_registry_version(server, NAME, VERSION).await;
    std::env::set_var(
        "SOCKET_NPM_REGISTRY",
        format!("{}/npm-registry", server.uri()),
    );
    let code = rollback::run(RollbackArgs {
        targets: Vec::new(),
        common: socket_patch_cli::args::GlobalArgs {
            cwd: cwd.to_path_buf(),
            json: true,
            yes: true,
            silent: true,
            patch_server_url: Some("https://patch.test".to_string()),
            ..socket_patch_cli::args::GlobalArgs::default()
        },
        preserve_state: false,
    })
    .await;
    std::env::remove_var("SOCKET_NPM_REGISTRY");
    code
}

/// `--mode hosted`.
fn hosted_args(cwd: &Path, api_url: String) -> ScanArgs {
    ScanArgs {
        socket_yml: Default::default(),
        paths: Vec::new(),
        packages: Vec::new(),
        common: socket_patch_cli::args::GlobalArgs {
            cwd: cwd.to_path_buf(),
            org: Some(ORG.to_string()),
            api_token: Some("fake".to_string()),
            api_url: Some(api_url),
            json: true,
            yes: true,
            ..socket_patch_cli::args::GlobalArgs::default()
        },
        batch_size: Some(100),
        prune: false,
        sync: false,
        mode: Some(ScanMode::Hosted),
        all_releases: false,
        vex: Default::default(),
        rollout: Default::default(),
    }
}

async fn mock_discovery(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{
                "purl": PURL,
                "patches": [{
                    "uuid": UUID, "purl": PURL, "tier": "free",
                    "cveIds": [], "ghsaIds": [], "severity": "high",
                    "title": "pnpm redirect fixture"
                }]
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": [{
                "uuid": UUID, "purl": PURL,
                "publishedAt": "2024-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free",
                "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
}

async fn mock_reference(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": {
                UUID: {
                    "status": "granted",
                    "url": HOSTED_URL,
                    "purl": PURL,
                    "artifacts": [{
                        "kind": "tarball",
                        "url": HOSTED_URL,
                        "integrity": { "sha512": PATCHED_SHA512 }
                    }],
                    "registryOverride": null
                }
            }
        })))
        .mount(server)
        .await;
}

/// `view/{uuid}` — the patch record the in-run VEX attests from (in memory).
async fn mock_view(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "uuid": UUID,
            "purl": PURL,
            "publishedAt": "2024-01-01T00:00:00Z",
            "files": {
                "package/index.js": {
                    "beforeHash": "a".repeat(64),
                    "afterHash": "b".repeat(64),
                }
            },
            "vulnerabilities": {
                GHSA: {
                    "cves": ["CVE-2024-9"],
                    "summary": "pnpm redirect vex fixture",
                    "severity": "high",
                    "description": "d"
                }
            },
            "description": "x", "license": "MIT", "tier": "free"
        })))
        .mount(server)
        .await;
}

/// A pnpm project whose only lockfile is a lockfileVersion 9.0 root
/// `pnpm-lock.yaml` resolving the patched package under `packages:` (the
/// shape the shared `npm/pnpm` golden fixture uses). An installed
/// `node_modules/<NAME>` copy makes the crawler discover it directly (a real
/// pnpm project always has one).
fn write_pnpm_project(root: &Path) {
    std::fs::write(
        root.join("package.json"),
        format!(
            r#"{{ "name": "consumer", "version": "0.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    let pkg = root.join("node_modules").join(NAME);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        format!(
            "lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      {NAME}:
        specifier: {VERSION}
        version: {VERSION}

packages:
  {NAME}@{VERSION}:
    resolution: {{integrity: {UPSTREAM_SHA512}}}

snapshots:
  {NAME}@{VERSION}: {{}}
"
        ),
    )
    .unwrap();
}

/// (a) The pnpm root-lock rewrite: the `resolution:` for the patched package
/// gains the `tarball:` key pointing at the hosted patch and its integrity
/// becomes the patched sha512, the upstream integrity is gone, no ledger is
/// written, a second run is a byte-stable no-op, and `rollback` restores the
/// pristine lock AND removes the auto-created pnpm-workspace.yaml.
#[tokio::test]
#[serial]
async fn hosted_rewrites_pnpm_root_lock_resolution() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let pristine_lock = std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap();

    let code = run(hosted_args(tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "scan --mode hosted should succeed for pnpm");

    let lock = std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap();
    // The resolution is spliced to `{integrity: <patched>, tarball: <hosted>}`
    // (golden `npm/pnpm` shape): assert the tarball key, the hosted URL, and
    // the patched integrity all landed on the resolution line.
    assert!(
        lock.contains(&format!("tarball: {HOSTED_URL}")),
        "resolution must carry the hosted tarball; got:\n{lock}"
    );
    assert!(
        lock.contains(PATCHED_SHA512),
        "resolution integrity must be the patched sha512; got:\n{lock}"
    );
    assert!(
        !lock.contains("UPSTREAMupstream"),
        "the upstream integrity must be replaced; got:\n{lock}"
    );
    // The importer specifier/version and snapshot key are untouched — only the
    // `resolution:` line is spliced (pnpm keys off `name@version`).
    assert!(
        lock.contains(&format!("{NAME}@{VERSION}:"))
            && lock.contains(&format!("specifier: {VERSION}")),
        "the importer/snapshot keys must be preserved; got:\n{lock}"
    );

    assert_no_ledger(tmp.path());

    // Zero-touch trust config: a rewritten root v9 lock auto-creates
    // pnpm-workspace.yaml with the root-only scaffold + `trustLockfile: true`
    // (pnpm >=11 rejects the redirected lock without it; 9/10 ignore the
    // key).
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    let ws = std::fs::read_to_string(&ws_path)
        .expect("the redirect must auto-create pnpm-workspace.yaml");
    assert_eq!(
        ws, "packages:\n  - '.'\ntrustLockfile: true\n",
        "created workspace file must be the scaffold + trust key"
    );

    // Idempotency: a second run rewrites nothing — the lock and the
    // auto-created workspace file stay byte-stable.
    let pristine = pristine_lock;
    let code = run(hosted_args(tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "second scan --mode hosted should succeed");
    let lock_after_rerun = std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap();
    assert_eq!(
        lock, lock_after_rerun,
        "the re-run must leave the lock byte-stable"
    );
    assert_eq!(
        std::fs::read_to_string(&ws_path).unwrap(),
        ws,
        "the re-run must leave pnpm-workspace.yaml byte-stable"
    );
    assert_no_ledger(tmp.path());

    // rollback: the upstream entry comes back from the registry, and the
    // trust key the run added (here: the whole scaffold file) goes with it.
    let code = rollback_hosted(tmp.path(), &server).await;
    assert_eq!(code, 0, "rollback must restore the pnpm pin");
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap(),
        pristine,
        "rollback restores the pristine lock byte for byte"
    );
    assert!(
        !ws_path.exists(),
        "the auto-created pnpm-workspace.yaml is removed with the pin"
    );
    assert_no_ledger(tmp.path());
}

/// MERGE case: a pre-existing pnpm-workspace.yaml (comments, multi-glob
/// packages, catalog — none of it ours) gains EXACTLY one appended
/// `trustLockfile: true` line after its last non-empty line; every other
/// byte survives verbatim. v5 keeps no ledger record of that edit, so
/// `rollback` cannot prove the line is ours: it restores the lock entry and
/// leaves the user's file (trust line included) alone, warning
/// `pnpm_trust_lockfile_left` instead of guessing.
#[tokio::test]
#[serial]
async fn hosted_merges_trust_key_into_existing_workspace_yaml_byte_exactly() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let user_ws =
        "# team workspace\npackages:\n  - '.'\n  - 'tools/*'\n\ncatalog:\n  react: ^18.0.0\n";
    std::fs::write(tmp.path().join("pnpm-workspace.yaml"), user_ws).unwrap();

    let code = run(hosted_args(tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "scan --mode hosted should succeed");

    let ws = std::fs::read_to_string(tmp.path().join("pnpm-workspace.yaml")).unwrap();
    assert_eq!(
        ws,
        "# team workspace\npackages:\n  - '.'\n  - 'tools/*'\n\ncatalog:\n  react: ^18.0.0\ntrustLockfile: true\n",
        "the merge must preserve every user byte and append exactly one line"
    );
    assert_no_ledger(tmp.path());

    let code = rollback_hosted(tmp.path(), &server).await;
    assert_eq!(code, 0, "rollback must restore the pnpm pin");
    assert!(
        !std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml"))
            .unwrap()
            .contains(HOSTED_URL),
        "the pin is restored upstream"
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("pnpm-workspace.yaml")).unwrap(),
        ws,
        "a user-authored workspace file is never edited by the restore"
    );
}

/// #400 / #402: a workspace file the trust edit must not append to — an
/// explicit opt-out spelled with a quoted key, a `trustLockfile : false`
/// key, or a flow-style document — is left byte-identical (no duplicate key,
/// no block line after a flow mapping), while the lock is still redirected.
/// A `...`-terminated file gains the key inside the document.
#[tokio::test]
#[serial]
async fn hosted_trust_edit_reads_the_workspace_yaml_shape() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    for (user_ws, want) in [
        ("packages:\n  - '.'\n\"trustLockfile\": false\n", None),
        ("packages:\n  - '.'\ntrustLockfile : false\n", None),
        ("{packages: [.]}\n", None),
        (
            "packages:\n  - '.'\n...\n",
            Some("packages:\n  - '.'\ntrustLockfile: true\n...\n"),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pnpm_project(tmp.path());
        std::fs::write(tmp.path().join("pnpm-workspace.yaml"), user_ws).unwrap();

        let code = run(hosted_args(tmp.path(), server.uri())).await;
        assert_eq!(code, 0, "scan --mode hosted should succeed for {user_ws:?}");
        assert!(
            std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml"))
                .unwrap()
                .contains(HOSTED_URL),
            "the lock is still redirected for {user_ws:?}"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("pnpm-workspace.yaml")).unwrap(),
            want.unwrap_or(user_ws),
            "workspace file for {user_ws:?}"
        );
    }
}

/// #1096: a pnpm-workspace.yaml with no keys at all (empty, comments only,
/// bare document markers) is a "no workspace" file to pnpm, but pnpm
/// 8.x–10.4 refuse every command once it holds a key without `packages`
/// ("packages field missing or empty"). The trust edit therefore splices in
/// the root-only `packages` scaffold with the trust key, and `rollback`
/// takes both back out, restoring the user's file byte for byte. A project
/// pinned to pnpm 9.0–10.4 gets no edit at all, as with no file (#734).
#[tokio::test]
#[serial]
async fn hosted_trust_edit_scaffolds_packages_in_a_keyless_workspace_yaml() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    const ADDED: &str = "packages:\n  - '.'\ntrustLockfile: true\n";
    for (user_ws, want) in [
        (
            "# pnpm settings go here\n",
            format!("# pnpm settings go here\n{ADDED}"),
        ),
        ("\n", format!("{ADDED}\n")),
        ("---\n", format!("---\n{ADDED}")),
        ("%YAML 1.2\n---\n", format!("%YAML 1.2\n---\n{ADDED}")),
        ("---\n...\n", format!("---\n{ADDED}...\n")),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pnpm_project(tmp.path());
        let ws_path = tmp.path().join("pnpm-workspace.yaml");
        std::fs::write(&ws_path, user_ws).unwrap();

        let code = run(hosted_args(tmp.path(), server.uri())).await;
        assert_eq!(code, 0, "scan --mode hosted should succeed for {user_ws:?}");
        assert_eq!(
            std::fs::read_to_string(&ws_path).unwrap(),
            want,
            "a keyless workspace file gains the packages scaffold too ({user_ws:?})"
        );

        let code = rollback_hosted(tmp.path(), &server).await;
        assert_eq!(
            code, 0,
            "rollback must restore the pnpm pin for {user_ws:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&ws_path).unwrap(),
            user_ws,
            "rollback restores the keyless workspace file byte for byte"
        );
    }

    // An empty file reads as the created scaffold, which rollback deletes
    // (pnpm reads an empty file and no file alike).
    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    std::fs::write(&ws_path, "").unwrap();
    assert_eq!(run(hosted_args(tmp.path(), server.uri())).await, 0);
    assert_eq!(std::fs::read_to_string(&ws_path).unwrap(), ADDED);
    assert_eq!(rollback_hosted(tmp.path(), &server).await, 0);
    assert!(
        !ws_path.exists(),
        "the scaffold-only file goes with the pin"
    );

    // A BOM-only file keeps its BOM first; several (empty) documents are
    // not spliced into at all.
    for (user_ws, want) in [
        ("\u{feff}\n", format!("\u{feff}\n{ADDED}")),
        ("---\n---\n", "---\n---\n".to_string()),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pnpm_project(tmp.path());
        let ws_path = tmp.path().join("pnpm-workspace.yaml");
        std::fs::write(&ws_path, user_ws).unwrap();
        assert_eq!(run(hosted_args(tmp.path(), server.uri())).await, 0);
        assert_eq!(
            std::fs::read_to_string(&ws_path).unwrap(),
            want,
            "{user_ws:?}"
        );
    }

    // A lock installed from the keyless file as a multi-package workspace
    // (pnpm <= 10.4 reads one as every nested package): a root-only
    // scaffold would drop the members, so the file stays untouched.
    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let lock_path = tmp.path().join("pnpm-lock.yaml");
    let lock = std::fs::read_to_string(&lock_path).unwrap();
    let with_member = lock.replacen("\npackages:", "\n  sub: {}\n\npackages:", 1);
    assert_ne!(with_member, lock);
    std::fs::write(&lock_path, with_member).unwrap();
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    std::fs::write(&ws_path, "# pnpm settings go here\n").unwrap();
    assert_eq!(run(hosted_args(tmp.path(), server.uri())).await, 0);
    assert_eq!(
        std::fs::read_to_string(&ws_path).unwrap(),
        "# pnpm settings go here\n",
        "a keyless multi-package workspace is left alone"
    );

    // Pinned to pnpm 9.15.9: the keyless file stays untouched (#734).
    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    std::fs::write(
        tmp.path().join("package.json"),
        format!(
            r#"{{ "name": "consumer", "version": "0.0.0", "packageManager": "pnpm@9.15.9", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    std::fs::write(&ws_path, "# pnpm settings go here\n").unwrap();
    assert_eq!(run(hosted_args(tmp.path(), server.uri())).await, 0);
    assert_eq!(
        std::fs::read_to_string(&ws_path).unwrap(),
        "# pnpm settings go here\n",
        "a pnpm 9 project's keyless workspace file is left alone"
    );
}

/// A CRLF pnpm-workspace.yaml stays CRLF through the trust edit: the key
/// it appends, and the scaffold a file with no keys gains, end in CRLF
/// like the lines around them. `rollback` takes the scaffold back out byte
/// for byte, and removes the file hosted mode created in either line
/// ending (a `core.autocrlf` checkout).
#[tokio::test]
#[serial]
async fn hosted_trust_edit_keeps_a_crlf_workspace_yaml_crlf() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    // (the user's file, the file after the scan, the file after rollback)
    let appended = "packages:\r\n  - '.'\r\n  - 'tools/*'\r\ntrustLockfile: true\r\n";
    for (user_ws, wired, rolled_back) in [
        (
            "packages:\r\n  - '.'\r\n  - 'tools/*'\r\n",
            appended,
            // A key appended to a file with keys is never taken back out.
            appended,
        ),
        (
            "# pnpm settings go here\r\n",
            "# pnpm settings go here\r\npackages:\r\n  - '.'\r\ntrustLockfile: true\r\n",
            "# pnpm settings go here\r\n",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pnpm_project(tmp.path());
        let ws_path = tmp.path().join("pnpm-workspace.yaml");
        std::fs::write(&ws_path, user_ws).unwrap();

        assert_eq!(run(hosted_args(tmp.path(), server.uri())).await, 0);
        assert_eq!(
            std::fs::read_to_string(&ws_path).unwrap(),
            wired,
            "the added lines end in CRLF ({user_ws:?})"
        );
        assert_eq!(rollback_hosted(tmp.path(), &server).await, 0);
        assert_eq!(
            std::fs::read_to_string(&ws_path).unwrap(),
            rolled_back,
            "{user_ws:?}"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    assert_eq!(run(hosted_args(tmp.path(), server.uri())).await, 0);
    let created = std::fs::read_to_string(&ws_path).unwrap();
    assert_eq!(created, "packages:\n  - '.'\ntrustLockfile: true\n");
    std::fs::write(&ws_path, created.replace('\n', "\r\n")).unwrap();
    assert_eq!(rollback_hosted(tmp.path(), &server).await, 0);
    assert!(
        !ws_path.exists(),
        "the created file goes with the pin, checked out as CRLF or not"
    );
}

/// #903 / #904: a `pnpm-lock.yaml` and `pnpm-workspace.yaml` saved with a
/// UTF-8 BOM read like their plain twins. The BOM lock gets the
/// `trustLockfile: true` auto-config (it used to read as unversioned and
/// skip it), `rollback` unwinds the pin it just wrote (it used to refuse the
/// lock as "not a pnpm lockfile") byte-exact, BOM included, and a BOM first
/// `trustLockfile: false` key is the user's explicit opt-out, not a missing
/// key a duplicate is appended after.
#[tokio::test]
#[serial]
async fn hosted_bom_lock_and_workspace_read_like_their_plain_twins() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    // A BOM lock, no workspace file: the trust scaffold is created and the
    // rollback restores the lock byte for byte.
    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let lock_path = tmp.path().join("pnpm-lock.yaml");
    let pristine = format!("\u{feff}{}", std::fs::read_to_string(&lock_path).unwrap());
    std::fs::write(&lock_path, &pristine).unwrap();

    let code = run(hosted_args(tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "scan --mode hosted should succeed on a BOM lock");
    let lock = std::fs::read_to_string(&lock_path).unwrap();
    assert!(lock.starts_with("\u{feff}lockfileVersion:"), "{lock}");
    assert!(
        lock.contains(HOSTED_URL),
        "the BOM lock is redirected: {lock}"
    );
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    assert_eq!(
        std::fs::read_to_string(&ws_path).ok().as_deref(),
        Some("packages:\n  - '.'\ntrustLockfile: true\n"),
        "a BOM v9 lock gets the trustLockfile auto-config"
    );

    let code = rollback_hosted(tmp.path(), &server).await;
    assert_eq!(code, 0, "rollback must unwind the pin on a BOM lock");
    assert_eq!(
        std::fs::read_to_string(&lock_path).unwrap(),
        pristine,
        "rollback restores the BOM lock byte for byte"
    );
    assert!(
        !ws_path.exists(),
        "the auto-created workspace file goes too"
    );

    // A BOM workspace file whose first key is the user's opt-out: left
    // byte-identical (no duplicate `trustLockfile`), lock still redirected.
    // One whose first key is something else gains the key once, BOM kept.
    for (user_ws, want) in [
        ("\u{feff}trustLockfile: false\npackages:\n  - '.'\n", None),
        ("\u{feff}trustLockfile: true\npackages:\n  - '.'\n", None),
        (
            "\u{feff}packages:\n  - '.'\n",
            Some("\u{feff}packages:\n  - '.'\ntrustLockfile: true\n"),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pnpm_project(tmp.path());
        std::fs::write(tmp.path().join("pnpm-workspace.yaml"), user_ws).unwrap();

        let code = run(hosted_args(tmp.path(), server.uri())).await;
        assert_eq!(code, 0, "scan --mode hosted should succeed for {user_ws:?}");
        assert!(
            std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml"))
                .unwrap()
                .contains(HOSTED_URL),
            "the lock is still redirected for {user_ws:?}"
        );
        let ws = std::fs::read_to_string(tmp.path().join("pnpm-workspace.yaml")).unwrap();
        assert_eq!(
            ws,
            want.unwrap_or(user_ws),
            "workspace file for {user_ws:?}"
        );
        assert_eq!(ws.matches("trustLockfile").count(), 1, "{ws:?}");
    }
}

/// `--dry-run` previews: NOTHING lands on disk — no lock rewrite, no
/// pnpm-workspace.yaml, no ledger — while the envelope still reports both
/// files as would-be-rewritten (`dryRun: true`).
#[tokio::test]
#[serial]
async fn hosted_dry_run_writes_neither_lock_nor_workspace_trust() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let lock_before = std::fs::read(tmp.path().join("pnpm-lock.yaml")).unwrap();

    let mut args = hosted_args(tmp.path(), server.uri());
    args.common.dry_run = true;
    let code = run(args).await;
    assert_eq!(code, 0, "dry-run scan --mode hosted should succeed");

    assert_eq!(
        std::fs::read(tmp.path().join("pnpm-lock.yaml")).unwrap(),
        lock_before,
        "dry-run must leave the lock byte-identical"
    );
    assert!(
        !tmp.path().join("pnpm-workspace.yaml").exists(),
        "dry-run must not create pnpm-workspace.yaml"
    );
    assert!(
        !tmp.path()
            .join(".socket/vendor/redirect-state.json")
            .exists(),
        "dry-run must not write the redirect ledger"
    );
}

/// LEGACY lock (pnpm 8's lockfileVersion '6.0', byte-real matrix shape): the
/// plain `/name@version:` key stays redirectable, but the trustLockfile
/// auto-config must NOT fire — pnpm 7/8 have neither the >=11 policy nor the
/// flag, so writing trust config for them would be pure noise. No
/// pnpm-workspace.yaml appears (and no ledger is written) — no workspace-trust
/// edit.
#[tokio::test]
#[serial]
async fn hosted_legacy_v6_lock_gets_no_workspace_trust_config() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        format!(
            r#"{{ "name": "consumer", "version": "0.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    let pkg = root.join("node_modules").join(NAME);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    // The v6 shape pnpm 8 emits (matrix hosted-pnpm8): quoted '6.0',
    // `/name@version:` package key.
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        format!(
            "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  {NAME}:
    specifier: {VERSION}
    version: {VERSION}

packages:

  /{NAME}@{VERSION}:
    resolution: {{integrity: {UPSTREAM_SHA512}}}
    dev: false
"
        ),
    )
    .unwrap();

    let code = run(hosted_args(root, server.uri())).await;
    assert_eq!(code, 0, "scan --mode hosted should succeed on a v6 lock");

    let lock = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
    assert!(
        lock.contains(&format!("tarball: {HOSTED_URL}")),
        "anchor: the v6 lock must still be redirected; got:\n{lock}"
    );
    assert!(
        !root.join("pnpm-workspace.yaml").exists(),
        "a legacy v6 lock must not trigger the trustLockfile auto-config"
    );
    assert_no_ledger(root);
}

/// (a2) SCOPED package: pnpm lockfileVersion 9 single-quotes `packages:` keys
/// that begin with `@` (`'@scope/name@1.0.0':` — YAML forbids a plain scalar
/// starting with `@`; verified against pnpm 10 output), and the API serves
/// scoped purls percent-encoded (`pkg:npm/%40scope/name@version`). The
/// rewriter must splice the resolution under the QUOTED key, and the run must
/// count the dep as redirected (ledger edit present) — a silent
/// entry-not-found here would leave every scoped npm package unredirected.
#[tokio::test]
#[serial]
async fn hosted_rewrites_pnpm_quoted_scoped_key() {
    const SCOPED_NAME: &str = "@socktest/in-proc-redirect-pnpm";
    const SCOPED_PURL: &str = "pkg:npm/%40socktest/in-proc-redirect-pnpm@1.0.0";
    const SCOPED_HOSTED_URL: &str = "https://patch.test/patch/npm/%40socktest/in-proc-redirect-pnpm/1.0.0/22222222-2222-4222-8222-222222222222/11111111-1111-4111-8111-111111111111/in-proc-redirect-pnpm-1.0.0.tgz";

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{
                "purl": SCOPED_PURL,
                "patches": [{
                    "uuid": UUID, "purl": SCOPED_PURL, "tier": "free",
                    "cveIds": [], "ghsaIds": [], "severity": "high",
                    "title": "pnpm scoped redirect fixture"
                }]
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": [{
                "uuid": UUID, "purl": SCOPED_PURL,
                "publishedAt": "2024-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free",
                "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": {
                UUID: {
                    "status": "granted",
                    "url": SCOPED_HOSTED_URL,
                    "purl": SCOPED_PURL,
                    "artifacts": [{
                        "kind": "tarball",
                        "url": SCOPED_HOSTED_URL,
                        "integrity": { "sha512": PATCHED_SHA512 }
                    }],
                    "registryOverride": null
                }
            }
        })))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        format!(
            r#"{{ "name": "consumer", "version": "0.0.0", "dependencies": {{ "{SCOPED_NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    let pkg = root.join("node_modules").join(SCOPED_NAME);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{SCOPED_NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    // The quoted-key shape below is byte-for-byte what pnpm 10 (lockfile 9.0)
    // emits for a scoped dependency.
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        format!(
            "lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      '{SCOPED_NAME}':
        specifier: {VERSION}
        version: {VERSION}

packages:

  '{SCOPED_NAME}@{VERSION}':
    resolution: {{integrity: {UPSTREAM_SHA512}}}

snapshots:

  '{SCOPED_NAME}@{VERSION}': {{}}
"
        ),
    )
    .unwrap();

    let code = run(hosted_args(root, server.uri())).await;
    assert_eq!(code, 0, "scan --mode hosted should succeed for scoped pnpm");

    let lock = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
    assert!(
        lock.contains(&format!(
            "  '{SCOPED_NAME}@{VERSION}':\n    resolution: {{integrity: {PATCHED_SHA512}, tarball: {SCOPED_HOSTED_URL}}}"
        )),
        "the QUOTED scoped key's resolution must be spliced (quotes preserved); got:\n{lock}"
    );
    assert!(
        !lock.contains("UPSTREAMupstream"),
        "the upstream integrity must be replaced; got:\n{lock}"
    );

    assert_no_ledger(root);
}

/// (b) `scan --mode hosted --vex`: the redirected pnpm patch is attested with
/// the `(redirected)` provenance marker (bytes are remote until install, so
/// this is the NO-VERIFY attestation built from this run's fetched record — the same
/// contract `scan_redirect_vex_emits_redirected_attestation` pins for npm).
#[tokio::test]
#[serial]
async fn hosted_pnpm_vex_emits_redirected_attestation() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());

    let vex_path = tmp.path().join("out.vex.json");
    let mut args = hosted_args(tmp.path(), server.uri());
    args.vex = socket_patch_cli::commands::vex::VexEmbedArgs {
        vex: Some(vex_path.clone()),
        vex_product: Some("pkg:npm/consumer@0.0.0".to_string()),
        ..Default::default()
    };

    let code = run(args).await;
    assert_eq!(code, 0, "scan --mode hosted --vex should succeed for pnpm");

    // The record reached the attestation in memory: nothing persisted.
    assert_no_ledger(tmp.path());

    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        1,
        "the redirected pnpm patch must be attested: {doc}"
    );
    assert_eq!(stmts[0]["vulnerability"]["name"], GHSA);
    assert_eq!(stmts[0]["status"], "not_affected");
    assert_eq!(stmts[0]["products"][0]["subcomponents"][0]["@id"], PURL);
    let impact = stmts[0]["impact_statement"].as_str().unwrap();
    assert!(
        impact.contains("(redirected)"),
        "the attestation must carry the (redirected) marker: {impact}"
    );
}

/// Manifest-less VEX after the in-process hosted rewrite of a v9 root lock
/// AND a legacy shrinkwrap-3 lock (pnpm 1/2): the project carries no
/// manifest (hosted mode never writes one), the hosted URL sits on the
/// operator's patch server (`--patch-server-url https://patch.test`).
///
/// * not installed, no ledger (v5): the lockfile reference + the patch API
///   record attest `(redirected)` from the integrity pin, then
///   hash-verified against an installed copy;
/// * `--offline`, no local record: `record_unavailable`, zero requests;
/// * a pre-v5 ledger carrying the record serves the offline run;
/// * lock reverted, that ledger kept: `redirect_unwired`, `--no-verify` too.
#[tokio::test]
#[serial]
async fn hosted_pnpm_manifestless_vex_from_lockfile_legacy_ledger_and_api() {
    use vex_e2e_common::{
        assert_absent, assert_attested, assert_not_attested, git_sha256, patch_view, run_vex,
        strip_manifest, Marker, PatchApi, VexRun,
    };
    const PATCHED: &[u8] = b"/* patched */\nmodule.exports = 1;\n";
    let vulns: &[(&str, &[&str])] = &[(GHSA, &["CVE-2024-9"])];

    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;

    for legacy in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pnpm_project(root);
        let lock_name = if legacy {
            std::fs::remove_file(root.join("pnpm-lock.yaml")).unwrap();
            std::fs::write(
                root.join("shrinkwrap.yaml"),
                format!(
                    "dependencies:\n  {NAME}: {VERSION}\npackages:\n  /{NAME}/{VERSION}:\n    dev: false\n    resolution:\n      integrity: {UPSTREAM_SHA512}\nregistry: 'https://registry.npmjs.org/'\nshrinkwrapMinorVersion: 9\nshrinkwrapVersion: 3\nspecifiers:\n  {NAME}: {VERSION}\n"
                ),
            )
            .unwrap();
            "shrinkwrap.yaml"
        } else {
            "pnpm-lock.yaml"
        };
        let pristine = std::fs::read(root.join(lock_name)).unwrap();
        let code = run(hosted_args(root, server.uri())).await;
        assert_eq!(code, 0, "scan --mode hosted ({lock_name})");
        let wired = std::fs::read_to_string(root.join(lock_name)).unwrap();
        assert!(wired.contains(HOSTED_URL), "{wired}");
        assert!(!root.join(".socket/manifest.json").exists());

        std::thread::scope(|s| {
            s.spawn(|| {
                let bin = vex_e2e_common::binary();
                let view = patch_view(
                    UUID,
                    PURL,
                    &[("package/index.js", &git_sha256(PATCHED))],
                    vulns,
                );
                let api = PatchApi::start(vec![(UUID.to_string(), view.clone())]);
                let online = |no_verify| VexRun {
                    patch_server_url: Some("https://patch.test".to_string()),
                    no_verify,
                    ..VexRun::online(&api)
                };
                strip_manifest(root);
                assert_no_ledger(root);
                std::fs::remove_dir_all(root.join("node_modules")).unwrap();
                let out = run_vex(&bin, root, &online(false));
                assert_eq!(out.code, Some(0), "[{lock_name}] ledger-less: {out}");
                assert_attested(out.doc(), PURL, UUID, Marker::Redirected, vulns);
                assert!(api.view_requests(UUID) >= 1);
                let pkg = root.join("node_modules").join(NAME);
                std::fs::create_dir_all(&pkg).unwrap();
                std::fs::write(
                    pkg.join("package.json"),
                    format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
                )
                .unwrap();
                std::fs::write(pkg.join("index.js"), PATCHED).unwrap();
                let out = run_vex(&bin, root, &online(false));
                assert_eq!(out.code, Some(0), "[{lock_name}] installed: {out}");
                assert_attested(out.doc(), PURL, UUID, Marker::Redirected, vulns);

                let seen = api.request_count();
                let out = run_vex(
                    &bin,
                    root,
                    &VexRun {
                        patch_server_url: Some("https://patch.test".to_string()),
                        ..VexRun::offline()
                    },
                );
                assert_eq!(out.code, Some(1), "[{lock_name}] offline: {out}");
                assert_not_attested(&out.envelope, PURL, "record_unavailable");
                assert_eq!(api.request_count(), seen);

                // A pre-v5 ledger's record is an extra local record source.
                let mut record = view.clone();
                let obj = record.as_object_mut().unwrap();
                obj.remove("purl");
                let exported = obj.remove("publishedAt").unwrap();
                obj.insert("exportedAt".to_string(), exported);
                let ledger = root.join(".socket/vendor/redirect-state.json");
                std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
                std::fs::write(
                    &ledger,
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "version": 1, "mode": "hosted", "records": { PURL: record },
                    }))
                    .unwrap(),
                )
                .unwrap();
                let out = run_vex(
                    &bin,
                    root,
                    &VexRun {
                        patch_server_url: Some("https://patch.test".to_string()),
                        ..VexRun::offline()
                    },
                );
                assert_eq!(
                    out.code,
                    Some(0),
                    "[{lock_name}] legacy ledger, offline: {out}"
                );
                assert_attested(out.doc(), PURL, UUID, Marker::Redirected, vulns);
                assert_eq!(api.request_count(), seen);

                std::fs::write(root.join(lock_name), &pristine).unwrap();
                for no_verify in [false, true] {
                    let out = run_vex(&bin, root, &online(no_verify));
                    assert_eq!(out.code, Some(1), "[{lock_name}] reverted: {out}");
                    assert_not_attested(&out.envelope, PURL, "redirect_unwired");
                    assert_absent(out.doc.as_ref(), PURL);
                }
            })
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
        });
    }
}

/// The CLI binary in the hermetic environment (`tests/common/hermetic.rs`).
/// Subprocess (not in-process `run`) so the `--json` stdout envelope can be
/// read back — the diagnostics under test ARE the envelope's
/// `redirect.warnings`.
fn scrubbed_cli() -> std::process::Command {
    hermetic::binary_command()
}

/// Run `scan --mode hosted --json` as a subprocess against `cwd` and parse
/// the stdout envelope (exit code, parsed JSON).
fn run_hosted_json(cwd: &Path, api_url: &str) -> (Option<i32>, serde_json::Value) {
    run_hosted_json_env(cwd, api_url, &[])
}

/// Legacy shrinkwrap projects support both installed discovery and the
/// lock-only supplement. Hosted mode edits their block resolutions without
/// changing unrelated packages or introducing npm-specific diagnostics.
#[tokio::test]
#[serial]
async fn hosted_legacy_shrinkwrap_project_redirects_and_discovers_uninstalled_packages() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        format!(
            r#"{{ "name": "consumer", "version": "0.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    let pkg = root.join("node_modules").join(NAME);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    // pnpm layout marker (pnpm 1/2 writes it, modern pnpm still does).
    std::fs::write(
        root.join("node_modules/.modules.yaml"),
        "packageManager: pnpm@2.17.0\n",
    )
    .unwrap();
    // shrinkwrapVersion-3 grammar (real shape from the legacy matrix):
    // v5-style `/name/version` keys, BLOCK-mapped resolution. One entry is
    // installed (NAME), one is lock-only — the supplement must see it.
    let shrinkwrap = format!(
        "dependencies:
  {NAME}: {VERSION}
packages:
  /{NAME}/{VERSION}:
    dev: false
    resolution:
      integrity: {UPSTREAM_SHA512}
  /legacy-only-dep/2.0.0:
    dev: false
    resolution:
      integrity: sha512-LEGACYONLYlegacyonly==
registry: 'https://registry.npmjs.org/'
shrinkwrapMinorVersion: 9
shrinkwrapVersion: 3
specifiers:
  {NAME}: {VERSION}
"
    );
    std::fs::write(root.join("shrinkwrap.yaml"), &shrinkwrap).unwrap();

    let (code, doc) = run_hosted_json(root, &server.uri());
    assert_eq!(code, Some(0), "fail-closed diagnostics still exit 0: {doc}");

    assert_eq!(
        hosted_pin_count(&doc),
        1,
        "legacy package must redirect: {doc}"
    );
    assert!(!doc.to_string().contains("redirect_npm_no_lockfile"));
    assert!(!doc.to_string().contains("redirect_pnpm_legacy_lockfile"));

    // The lockfile-only supplement reads shrinkwrap.yaml: the uninstalled
    // `/legacy-only-dep/2.0.0` entry surfaces.
    assert_eq!(
        doc["lockfileOnlyPackages"], 1,
        "shrinkwrap.yaml must feed the lockfile-only supplement: {doc}"
    );

    let rewritten = std::fs::read_to_string(root.join("shrinkwrap.yaml")).unwrap();
    assert!(
        rewritten.contains(&format!("tarball: {HOSTED_URL}")),
        "{rewritten}"
    );
    assert!(rewritten.contains("integrity: sha512-LEGACYONLYlegacyonly=="));
}

/// (d) hosted over a VENDORED pnpm lock (the mode-conversion matrix's projB
/// shape: overrides + `<name>@file:.socket/vendor/…` packages/snapshots
/// keys): the per-dep warning must be `redirect_pnpm_entry_vendored`
/// pointing at `vendor --revert` — not the `redirect_pnpm_entry_not_found`
/// wording that reads as "not locked" and invites a `pnpm install`
/// wild-goose chase. Fail-closed unchanged: zero redirects, lock untouched,
/// no redirect ledger.
#[tokio::test]
#[serial]
async fn hosted_over_vendored_pnpm_lock_diagnoses_vendored_not_missing() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        format!(
            r#"{{ "name": "consumer", "version": "0.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    let pkg = root.join("node_modules").join(NAME);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    // Byte-real vendored v9 shape (mode-conversion snap-B, renamed to the
    // fixture package).
    let vendored_spec = format!(
        "file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/{NAME}-{VERSION}.tgz"
    );
    let lock = format!(
        "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  {NAME}@{VERSION}: {vendored_spec}

importers:

  .:
    dependencies:
      {NAME}:
        specifier: {vendored_spec}
        version: {vendored_spec}

packages:

  {NAME}@{vendored_spec}:
    resolution: {{integrity: {UPSTREAM_SHA512}, tarball: {vendored_spec}}}
    version: {VERSION}

snapshots:

  {NAME}@{vendored_spec}: {{}}
"
    );
    std::fs::write(root.join("pnpm-lock.yaml"), &lock).unwrap();

    let (code, doc) = run_hosted_json(root, &server.uri());
    assert_eq!(code, Some(0), "fail-closed diagnostics still exit 0: {doc}");

    let warnings = doc["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "redirect_pnpm_entry_vendored"),
        "the vendored state must be named: {doc}"
    );
    let detail = warnings
        .iter()
        .find(|w| w["code"] == "redirect_pnpm_entry_vendored")
        .and_then(|w| w["detail"].as_str())
        .unwrap();
    assert!(
        detail.contains("vendor --revert"),
        "detail must give the mode-switch path: {detail}"
    );
    assert!(
        !doc.to_string().contains("redirect_pnpm_entry_not_found"),
        "the not-locked wording must be gone for a vendored dep: {doc}"
    );
    assert_eq!(hosted_pin_count(&doc), 0, "nothing redirects: {doc}");
    assert_eq!(
        std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap(),
        lock,
        "the vendored lock must be byte-untouched (fail-closed)"
    );
    assert!(
        !root.join(".socket/vendor/redirect-state.json").exists(),
        "a zero-redirect run must not write a redirect ledger"
    );
}

/// A URL in one instance must not confirm the whole package while another
/// peer instance remains upstream. This also prevents an unverified --vex
/// attestation from being created for an incomplete rewrite.
#[tokio::test]
#[serial]
async fn hosted_partial_pnpm_redirect_is_not_confirmed_by_url_presence() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let lock = format!("lockfileVersion: '6.0'\npackages:\n  /{NAME}@{VERSION}:\n    resolution: {{integrity: {PATCHED_SHA512}, tarball: {HOSTED_URL}}}\n  /{NAME}@{VERSION}(unbalanced:\n    resolution: {{integrity: {UPSTREAM_SHA512}}}\n");
    std::fs::write(tmp.path().join("pnpm-lock.yaml"), &lock).unwrap();
    let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(
        hosted_pin_count(&doc),
        0,
        "incomplete package must not be confirmed: {doc}"
    );
    assert!(doc["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["code"] == "redirect_pnpm_unsupported_lock_key"));
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap(),
        lock
    );
    assert!(!tmp
        .path()
        .join(".socket/vendor/redirect-state.json")
        .exists());
}

/// A pnpm workspace: the root holds `pnpm-workspace.yaml` and the only
/// `pnpm-lock.yaml` (importer `packages/a`); the member `packages/a` holds
/// its manifest and the installed copy, as pnpm lays it out.
fn write_pnpm_workspace(root: &Path) -> std::path::PathBuf {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "root", "private": true }"#,
    )
    .unwrap();
    std::fs::write(
        root.join("pnpm-workspace.yaml"),
        "packages:\n  - packages/*\n",
    )
    .unwrap();
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        format!(
            "lockfileVersion: '9.0'

importers:
  .: {{}}
  packages/a:
    dependencies:
      {NAME}:
        specifier: {VERSION}
        version: {VERSION}

packages:
  {NAME}@{VERSION}:
    resolution: {{integrity: {UPSTREAM_SHA512}}}

snapshots:
  {NAME}@{VERSION}: {{}}
"
        ),
    )
    .unwrap();
    let member = root.join("packages/a");
    let pkg = member.join("node_modules").join(NAME);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        member.join("package.json"),
        format!(
            r#"{{ "name": "a", "version": "1.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    member
}

/// Assert the run refused with `redirect_pnpm_lockfile_elsewhere`, naming
/// the governing lock, and wrote nothing anywhere.
fn assert_refused_lock_elsewhere(
    code: Option<i32>,
    doc: &serde_json::Value,
    lock: &Path,
    lock_before: &str,
    cwd: &Path,
) {
    assert_eq!(
        code,
        Some(1),
        "a found-but-unpinnable patch is not success: {doc}"
    );
    assert_eq!(doc["status"], "error", "{doc}");
    assert_eq!(
        doc["error"]["code"], "redirect_pnpm_lockfile_elsewhere",
        "{doc}"
    );
    let message = doc["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("pnpm-lock.yaml") && message.contains("nothing was written"),
        "the error names the governing lock: {message}"
    );
    assert_eq!(std::fs::read_to_string(lock).unwrap(), lock_before);
    assert!(
        !cwd.join(".socket").exists(),
        "nothing written in the member"
    );
    assert!(!cwd.join("pnpm-workspace.yaml").exists());
}

/// #590: `scan --mode hosted` from a pnpm workspace member saw no lock in
/// the member, pinned nothing, and exited 0 with `success` and an npm
/// "no package-lock.json" warning while pnpm installs the unpatched copy
/// from the root lock. It now refuses and names the root.
#[tokio::test]
#[serial]
async fn hosted_scan_from_pnpm_workspace_member_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let member = write_pnpm_workspace(tmp.path());
    let lock = tmp.path().join("pnpm-lock.yaml");
    let before = std::fs::read_to_string(&lock).unwrap();

    let (code, doc) = run_hosted_json(&member, &server.uri());
    assert_refused_lock_elsewhere(code, &doc, &lock, &before, &member);

    // `get <uuid> --mode hosted` takes the same path.
    let out = scrubbed_cli()
        .args([
            "get",
            UUID,
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            member.to_str().unwrap(),
            "--api-url",
            &server.uri(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ])
        .output()
        .expect("run socket-patch");
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "get --json output is not JSON ({e}):\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_refused_lock_elsewhere(out.status.code(), &doc, &lock, &before, &member);

    // From the workspace root the same patch is pinned.
    let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(hosted_pin_count(&doc), 1, "{doc}");
    assert!(std::fs::read_to_string(&lock).unwrap().contains(HOSTED_URL));
}

/// #590, `lockfile-dir=..` variant: pnpm writes the project's lock to the
/// parent directory, so the project directory has none.
#[tokio::test]
#[serial]
async fn hosted_scan_with_pnpm_lockfile_dir_elsewhere_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_pnpm_project(&proj);
    std::fs::rename(
        proj.join("pnpm-lock.yaml"),
        tmp.path().join("pnpm-lock.yaml"),
    )
    .unwrap();
    std::fs::write(proj.join(".npmrc"), "lockfile-dir=..\n").unwrap();
    let lock = tmp.path().join("pnpm-lock.yaml");
    let before = std::fs::read_to_string(&lock).unwrap();

    let (code, doc) = run_hosted_json(&proj, &server.uri());
    assert_refused_lock_elsewhere(code, &doc, &lock, &before, &proj);
}

/// pnpm inherits workspace-root config even when
/// invoked from a member. Absolute npmrc paths isolate inheritance; relative
/// YAML paths are resolved from the member cwd by pnpm 10.34.5 itself.
async fn assert_workspace_configured_lock_refused(case: &str) {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("workspace");
    std::fs::create_dir_all(&root).unwrap();
    let member = write_pnpm_workspace(&root);
    let lock_dir = if case == "root-npmrc-absolute" {
        let dir = tmp.path().join("locks");
        std::fs::write(
            root.join(".npmrc"),
            format!("lockfile-dir={}\n", dir.display()),
        )
        .unwrap();
        dir
    } else if case == "root-yaml-relative" {
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nlockfileDir: ../locks\n",
        )
        .unwrap();
        root.join("packages/locks")
    } else {
        let dir = tmp.path().join("yaml-locks");
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            format!(
                "packages:\n  - packages/*\nlockfileDir: {}\n",
                dir.display()
            ),
        )
        .unwrap();
        std::fs::write(member.join(".npmrc"), "lockfile-dir=../unused-locks\n").unwrap();
        dir
    };
    std::fs::create_dir_all(&lock_dir).unwrap();
    let lock = lock_dir.join("pnpm-lock.yaml");
    std::fs::rename(root.join("pnpm-lock.yaml"), &lock).unwrap();
    let before = std::fs::read_to_string(&lock).unwrap();
    let (code, doc) = run_hosted_json(&member, &server.uri());
    assert_refused_lock_elsewhere(code, &doc, &lock, &before, &member);
}

#[tokio::test]
#[serial]
async fn hosted_scan_inherits_workspace_npmrc_lockfile_dir() {
    assert_workspace_configured_lock_refused("root-npmrc-absolute").await;
}

#[tokio::test]
#[serial]
async fn hosted_scan_resolves_inherited_lockfile_dir_from_cwd() {
    assert_workspace_configured_lock_refused("root-yaml-relative").await;
}

#[tokio::test]
#[serial]
async fn hosted_scan_workspace_yaml_overrides_member_npmrc() {
    assert_workspace_configured_lock_refused("root-yaml-precedence").await;
}

/// The workspace root as refusals and warnings name it: canonical (Windows
/// expands 8.3 names) without the verbatim `\\?\` prefix.
fn member_root(tmp: &tempfile::TempDir) -> std::path::PathBuf {
    hermetic::os_spelling(tmp.path())
}

/// Every redirect warning's text, unescaped: a JSON dump doubles each
/// Windows `\`, so a path would never match.
fn warning_texts(doc: &serde_json::Value) -> String {
    let mut out = String::new();
    for warning in doc["warnings"].as_array().into_iter().flatten() {
        for value in warning.as_object().into_iter().flat_map(|o| o.values()) {
            if let Some(text) = value.as_str() {
                out.push_str(text);
                out.push('\n');
            }
        }
        if let Some(text) = warning.as_str() {
            out.push_str(text);
            out.push('\n');
        }
    }
    out
}

/// #880: a workspace member with its own lock (`sharedWorkspaceLockfile:
/// false`) is pinned through its own lock, but pnpm reads `trustLockfile`
/// only from the workspace root's `pnpm-workspace.yaml`. Hosted mode used
/// to create a nested `packages: ['.']` + `trustLockfile: true` file in the
/// member, which pnpm ignores, so every root install failed on pnpm 11/12
/// while the scan reported success. It now refuses before any write and
/// names the root file; once that file trusts the lock, the member pins
/// with no nested file.
#[tokio::test]
#[serial]
async fn hosted_scan_from_pnpm_member_with_own_lock_never_nests_trust_config() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = member_root(&tmp);
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "root", "private": true }"#,
    )
    .unwrap();
    let root_ws = root.join("pnpm-workspace.yaml");
    let ws_before = "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n";
    std::fs::write(&root_ws, ws_before).unwrap();
    let member = root.join("packages/a");
    std::fs::create_dir_all(&member).unwrap();
    write_pnpm_project(&member);
    let lock = member.join("pnpm-lock.yaml");
    let lock_before = std::fs::read_to_string(&lock).unwrap();

    let (code, doc) = run_hosted_json(&member, &server.uri());
    assert_eq!(code, Some(1), "{doc}");
    assert_eq!(doc["status"], "error", "{doc}");
    assert_eq!(
        doc["error"]["code"], "redirect_pnpm_settings_elsewhere",
        "{doc}"
    );
    let message = doc["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&root_ws.display().to_string())
            && message.contains("trustLockfile: true")
            && message.contains("nothing was written"),
        "the error names the root file and the key to add: {message}"
    );
    assert_eq!(std::fs::read_to_string(&lock).unwrap(), lock_before);
    assert_eq!(std::fs::read_to_string(&root_ws).unwrap(), ws_before);
    assert!(!member.join("pnpm-workspace.yaml").exists());

    // With the key in the root file (what pnpm reads), the member pins and
    // no nested settings file is created.
    let ws_trusted = format!("{ws_before}trustLockfile: true\n");
    std::fs::write(&root_ws, &ws_trusted).unwrap();
    let (code, doc) = run_hosted_json(&member, &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(hosted_pin_count(&doc), 1, "{doc}");
    assert!(std::fs::read_to_string(&lock).unwrap().contains(HOSTED_URL));
    assert!(
        !member.join("pnpm-workspace.yaml").exists(),
        "pnpm ignores a member's settings file; none is created"
    );
    assert_eq!(std::fs::read_to_string(&root_ws).unwrap(), ws_trusted);
    let warnings = warning_texts(&doc);
    assert!(
        warnings.contains(&root_ws.display().to_string()) && warnings.contains("already carries"),
        "the trust warning names the root file: {warnings}"
    );
}

/// #1006: a project below a `pnpm-workspace.yaml` whose `packages:` globs
/// do not list it (an `examples/` app) is no workspace member. pnpm
/// 11.28+/12 install it standalone, with its own lock, and read
/// `trustLockfile` only from its own settings file, so hosted mode pins the
/// lock and creates that file as for any single project; the unrelated
/// root file is left byte-identical.
#[tokio::test]
#[serial]
async fn hosted_scan_from_pnpm_project_outside_workspace_globs_pins_and_nests_trust() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = member_root(&tmp);
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "root", "private": true }"#,
    )
    .unwrap();
    let root_ws = root.join("pnpm-workspace.yaml");
    let ws_before = "packages:\n  - 'packages/*'\n";
    std::fs::write(&root_ws, ws_before).unwrap();
    let demo = root.join("examples/demo");
    std::fs::create_dir_all(&demo).unwrap();
    write_pnpm_project(&demo);

    let (code, doc) = run_hosted_json(&demo, &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(hosted_pin_count(&doc), 1, "{doc}");
    let lock = std::fs::read_to_string(demo.join("pnpm-lock.yaml")).unwrap();
    assert!(lock.contains(HOSTED_URL), "{lock}");
    let nested = std::fs::read_to_string(demo.join("pnpm-workspace.yaml")).unwrap();
    assert!(nested.contains("trustLockfile: true"), "{nested}");
    assert_eq!(std::fs::read_to_string(&root_ws).unwrap(), ws_before);
}

/// A listed member's own `pnpm-lock.yaml` under the default shared
/// workspace lock is one pnpm never reads: `pnpm install` in the member
/// installs from the workspace root's lock and leaves the member's alone
/// (pnpm 10.34 and 11.27). A pin written there would never be installed, so
/// the scan refuses and names the workspace root instead of reporting a
/// patch nothing delivers.
#[tokio::test]
#[serial]
async fn hosted_scan_from_pnpm_member_with_an_unread_lock_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = member_root(&tmp);
    let root_ws = root.join("pnpm-workspace.yaml");
    let ws = "packages:\n  - 'packages/*'\n";
    std::fs::write(&root_ws, ws).unwrap();
    let member = root.join("packages/a");
    std::fs::create_dir_all(&member).unwrap();
    write_pnpm_project(&member);
    let lock = member.join("pnpm-lock.yaml");
    let before = std::fs::read_to_string(&lock).unwrap();

    let (code, doc) = run_hosted_json(&member, &server.uri());
    assert_refused_workspace_lock_elsewhere("pnpm member", code, &doc, &lock, &before, &member);
    let message = doc["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&root.display().to_string()),
        "the refusal names the workspace root to run from: {message}"
    );
    assert_eq!(std::fs::read_to_string(&root_ws).unwrap(), ws);
    assert!(!member.join("pnpm-workspace.yaml").exists());
}

/// #880: an explicit `trustLockfile: false` in the root file is the user's
/// call, respected as in a single project: the member pins, nothing is
/// nested, and the warning names the root file. The workspace turns the
/// shared lock off, so the member's own lock is the one pnpm installs it
/// from.
#[tokio::test]
#[serial]
async fn hosted_scan_from_pnpm_member_respects_root_trust_opt_out() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = member_root(&tmp);
    let root_ws = root.join("pnpm-workspace.yaml");
    let ws = "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\ntrustLockfile: false\n";
    std::fs::write(&root_ws, ws).unwrap();
    let member = root.join("packages/a");
    std::fs::create_dir_all(&member).unwrap();
    write_pnpm_project(&member);

    let (code, doc) = run_hosted_json(&member, &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(hosted_pin_count(&doc), 1, "{doc}");
    assert!(!member.join("pnpm-workspace.yaml").exists());
    assert_eq!(std::fs::read_to_string(&root_ws).unwrap(), ws);
    let warnings = warning_texts(&doc);
    assert!(
        warnings.contains(&root_ws.display().to_string())
            && warnings.contains("trustLockfile: false"),
        "{warnings}"
    );
}

/// An npm / yarn / Bun workspace: the root `package.json` lists
/// `packages/*` under `workspaces` (array form, or yarn classic's
/// `{packages, nohoist}` object form) and holds the only lock, `lock_name`;
/// the member `packages/a` holds its manifest and its own unhoisted copy.
fn write_package_json_workspace(
    root: &Path,
    lock_name: &str,
    object_form: bool,
) -> std::path::PathBuf {
    let workspaces = if object_form {
        r#"{ "packages": ["packages/*"], "nohoist": ["**/in-proc-redirect-pnpm"] }"#
    } else {
        r#"["packages/*"]"#
    };
    std::fs::write(
        root.join("package.json"),
        format!(r#"{{ "name": "root", "private": true, "workspaces": {workspaces} }}"#),
    )
    .unwrap();
    std::fs::write(root.join(lock_name), format!("# root lock {lock_name}\n")).unwrap();
    let member = root.join("packages/a");
    let pkg = member.join("node_modules").join(NAME);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        member.join("package.json"),
        format!(
            r#"{{ "name": "a", "version": "1.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    member
}

/// #884: `scan --mode hosted` and `get <uuid> --mode hosted` from an npm,
/// yarn classic, yarn berry or Bun workspace member found the member's
/// copy, read no lock in the member, pinned nothing, and exited 0 with
/// `success` and an npm "no package-lock.json" warning, while the package
/// manager installs the unpatched copy from the root lock. They now refuse
/// and name the workspace root.
#[tokio::test]
#[serial]
async fn hosted_scan_from_package_json_workspace_member_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    for (lock_name, object_form) in [
        ("package-lock.json", false),
        ("npm-shrinkwrap.json", false),
        ("yarn.lock", false),
        ("yarn.lock", true),
        ("bun.lock", false),
        ("bun.lockb", false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let member = write_package_json_workspace(tmp.path(), lock_name, object_form);
        let lock = tmp.path().join(lock_name);
        let before = std::fs::read_to_string(&lock).unwrap();
        let case = format!("{lock_name} (object form: {object_form})");

        let (code, doc) = run_hosted_json(&member, &server.uri());
        assert_refused_workspace_lock_elsewhere(&case, code, &doc, &lock, &before, &member);

        let out = scrubbed_cli()
            .args([
                "get",
                UUID,
                "--mode",
                "hosted",
                "--json",
                "--yes",
                "--cwd",
                member.to_str().unwrap(),
                "--api-url",
                &server.uri(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ])
            .output()
            .expect("run socket-patch");
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{case}: get --json output is not JSON ({e}):\n{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        assert_refused_workspace_lock_elsewhere(
            &case,
            out.status.code(),
            &doc,
            &lock,
            &before,
            &member,
        );
    }
}

/// A workspace member `packages/a` holding the patched package, under a
/// root whose `manifest` (`package.json` or `vlt.json`) declares
/// `workspaces` and whose lock is `lock_name`.
fn write_workspace_member(
    root: &Path,
    manifest: &str,
    manifest_text: &str,
    lock_name: &str,
) -> std::path::PathBuf {
    std::fs::write(root.join(manifest), manifest_text).unwrap();
    if manifest != "package.json" {
        std::fs::write(
            root.join("package.json"),
            r#"{ "name": "root", "private": true }"#,
        )
        .unwrap();
    }
    std::fs::write(root.join(lock_name), format!("# root lock {lock_name}\n")).unwrap();
    let member = root.join("packages/a");
    let pkg = member.join("node_modules").join(NAME);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        member.join("package.json"),
        format!(
            r#"{{ "name": "a", "version": "1.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    member
}

/// #1071: npm, yarn and Bun resolve `workspaces` with full glob syntax, so
/// a root listing `packages/{a,b}` or `packages/[a-c]` governs
/// `packages/a`. The member matcher compared `{` and `[` literally, so a
/// hosted run from the member pinned nothing and exited 0.
#[tokio::test]
#[serial]
async fn hosted_scan_from_brace_or_class_glob_workspace_member_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    for pattern in [
        "packages/{a,b}",
        "packages/[a-c]",
        "{apps,packages}/*",
        "packages/[!b]",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let member = write_workspace_member(
            tmp.path(),
            "package.json",
            &format!(r#"{{ "name": "root", "private": true, "workspaces": ["{pattern}"] }}"#),
            "package-lock.json",
        );
        let lock = tmp.path().join("package-lock.json");
        let before = std::fs::read_to_string(&lock).unwrap();
        let (code, doc) = run_hosted_json(&member, &server.uri());
        assert_refused_workspace_lock_elsewhere(pattern, code, &doc, &lock, &before, &member);
    }
}

/// #1097: the member matcher read every root's `workspaces` the npm way.
/// yarn classic ignores `!` patterns (`packages/a` stays a member of
/// `["packages/*", "!packages/a"]`), as does Bun before 1.3 (a `bun.lock`
/// with no `configVersion`, or a binary `bun.lockb` without its
/// `cNfGvRsN` twin, #1492), and npm and yarn
/// match extglobs (`packages/@(a|b)`). The matcher dropped those members,
/// so a hosted `scan` / `get` from one pinned nothing and exited 0.
#[tokio::test]
#[serial]
async fn hosted_run_from_negated_or_extglob_workspace_member_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    const CLASSIC: &str =
        "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n";
    const BERRY: &str = "__metadata:\n  version: 8\n  cacheKey: 10c0\n";
    const OLD_BUN: &str = "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {}\n}\n";
    let negated = r#"["packages/*", "!packages/a"]"#;
    for (workspaces, lock_name, lock_text) in [
        (negated, "yarn.lock", CLASSIC),
        (negated, "bun.lock", OLD_BUN),
        (negated, "bun.lockb", "bun-lockfile-format-v0\n"),
        (r#"["packages/@(a|b)"]"#, "package-lock.json", "{}\n"),
        (r#"["packages/+(a|c)"]"#, "npm-shrinkwrap.json", "{}\n"),
        (r#"["packages/!(z)"]"#, "package-lock.json", "{}\n"),
        (r#"["packages/?(a)"]"#, "yarn.lock", CLASSIC),
        (r#"["packages/*(a|b)"]"#, "yarn.lock", BERRY),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let member = write_workspace_member(
            tmp.path(),
            "package.json",
            &format!(r#"{{ "name": "root", "private": true, "workspaces": {workspaces} }}"#),
            lock_name,
        );
        let lock = tmp.path().join(lock_name);
        std::fs::write(&lock, lock_text).unwrap();
        let case = format!("{workspaces} with {lock_name}");
        let (code, doc) = run_hosted_json(&member, &server.uri());
        assert_refused_workspace_lock_elsewhere(&case, code, &doc, &lock, lock_text, &member);

        let out = scrubbed_cli()
            .args([
                "get",
                UUID,
                "--mode",
                "hosted",
                "--json",
                "--yes",
                "--cwd",
                member.to_str().unwrap(),
                "--api-url",
                &server.uri(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ])
            .output()
            .expect("run socket-patch");
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{case}: get --json output is not JSON ({e}):\n{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        assert_refused_workspace_lock_elsewhere(
            &format!("get: {case}"),
            out.status.code(),
            &doc,
            &lock,
            lock_text,
            &member,
        );
    }
}

/// #1490: yarn berry matches `workspaces` with picomatch, which also reads
/// regex groups, POSIX classes and `..` segments. The matcher read them as
/// literal text, so a hosted `scan` / `get` from such a member pinned
/// nothing and exited 0.
#[tokio::test]
#[serial]
async fn hosted_run_from_berry_picomatch_workspace_member_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    const BERRY: &str = "__metadata:\n  version: 8\n  cacheKey: 10c0\n";
    for workspaces in [
        r#"["packages/(a|b)"]"#,
        r#"["packages/pkg-(x|y)", "packages/(a|z)?"]"#,
        r#"["packages/[[:alpha:]]"]"#,
        r#"["packages/b/../a"]"#,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let member = write_workspace_member(
            tmp.path(),
            "package.json",
            &format!(r#"{{ "name": "root", "private": true, "workspaces": {workspaces} }}"#),
            "yarn.lock",
        );
        let lock = tmp.path().join("yarn.lock");
        std::fs::write(&lock, BERRY).unwrap();
        let (code, doc) = run_hosted_json(&member, &server.uri());
        assert_refused_workspace_lock_elsewhere(workspaces, code, &doc, &lock, BERRY, &member);

        let out = scrubbed_cli()
            .args([
                "get",
                UUID,
                "--mode",
                "hosted",
                "--json",
                "--yes",
                "--cwd",
                member.to_str().unwrap(),
                "--api-url",
                &server.uri(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ])
            .output()
            .expect("run socket-patch");
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{workspaces}: get --json output is not JSON ({e}):\n{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        assert_refused_workspace_lock_elsewhere(
            &format!("get: {workspaces}"),
            out.status.code(),
            &doc,
            &lock,
            BERRY,
            &member,
        );
    }
}

/// #942: vlt reads its workspaces from `vlt.json` and keeps one
/// `vlt-lock.json` at that root, so a hosted run from a member found the
/// member's copy, read no lock, pinned nothing and exited 0. It now
/// refuses and names the vlt workspace root, for every `workspaces` shape
/// vlt accepts (a string, an array, an object of groups).
#[tokio::test]
#[serial]
async fn hosted_scan_from_vlt_workspace_member_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    for workspaces in [
        r#""packages/*""#,
        r#"["packages/*"]"#,
        r#"{ "apps": "apps/*", "libs": ["packages/{a,b}"] }"#,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let member = write_workspace_member(
            tmp.path(),
            "vlt.json",
            &format!(r#"{{ "workspaces": {workspaces} }}"#),
            "vlt-lock.json",
        );
        let lock = tmp.path().join("vlt-lock.json");
        let before = std::fs::read_to_string(&lock).unwrap();
        let (code, doc) = run_hosted_json(&member, &server.uri());
        assert_refused_workspace_lock_elsewhere(workspaces, code, &doc, &lock, &before, &member);
        assert!(
            doc["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("vlt.json"),
            "{workspaces}: the error names vlt.json: {doc}"
        );
    }
}

fn assert_refused_workspace_lock_elsewhere(
    case: &str,
    code: Option<i32>,
    doc: &serde_json::Value,
    lock: &Path,
    lock_before: &str,
    cwd: &Path,
) {
    assert_eq!(
        code,
        Some(1),
        "{case}: a found-but-unpinnable patch is not success: {doc}"
    );
    assert_eq!(doc["status"], "error", "{case}: {doc}");
    assert_eq!(
        doc["error"]["code"], "redirect_workspace_lockfile_elsewhere",
        "{case}: {doc}"
    );
    let message = doc["error"]["message"].as_str().unwrap_or_default();
    let lock_name = lock.file_name().unwrap().to_str().unwrap();
    assert!(
        message.contains(lock_name) && message.contains("nothing was written"),
        "{case}: the error names the governing lock: {message}"
    );
    assert_eq!(
        std::fs::read_to_string(lock).unwrap(),
        lock_before,
        "{case}"
    );
    assert!(
        !cwd.join(".socket").exists(),
        "{case}: nothing written in the member"
    );
}

/// Pin the project's pnpm: package.json `packageManager` and/or the
/// installed `node_modules/.modules.yaml` record (pnpm 9's YAML spelling).
fn pin_pnpm(root: &Path, package_json: Option<&str>, modules_yaml: Option<&str>) {
    if let Some(version) = package_json {
        std::fs::write(
            root.join("package.json"),
            format!(
                r#"{{ "name": "consumer", "version": "0.0.0", "packageManager": "pnpm@{version}", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
            ),
        )
        .unwrap();
    }
    if let Some(version) = modules_yaml {
        std::fs::write(
            root.join("node_modules/.modules.yaml"),
            format!("hoistPattern:\n  - '*'\nlayoutVersion: 5\npackageManager: pnpm@{version}\n"),
        )
        .unwrap();
    }
}

/// #734: on pnpm 9.0–10.4 a created `packages: ['.']` file makes a
/// single-package project a root-only workspace where `pnpm add <pkg>`
/// fails with ERR_PNPM_ADDING_TO_ROOT, and those releases never read
/// `trustLockfile`. A project pinned there (installed record or
/// package.json) gets its lock pinned and no pnpm-workspace.yaml; the
/// warning says why and how to add trust on pnpm >= 11. After the upgrade a
/// re-run creates the file, and rollback removes it with the pin.
#[tokio::test]
#[serial]
async fn hosted_pnpm_9_through_10_4_project_gets_no_root_only_workspace() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;

    for (package_json, modules_yaml, named) in [
        (
            None,
            Some("9.15.9"),
            "pnpm@9.15.9 (node_modules/.modules.yaml)",
        ),
        (
            Some("10.4.1"),
            None,
            "pnpm@10.4.1 (package.json packageManager)",
        ),
        (
            Some("9.15.9"),
            Some("9.15.9"),
            "pnpm@9.15.9 (package.json packageManager)",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pnpm_project(tmp.path());
        pin_pnpm(tmp.path(), package_json, modules_yaml);

        let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
        assert_eq!(code, Some(0), "{doc}");
        let lock = std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap();
        assert!(lock.contains(HOSTED_URL), "{lock}");
        assert!(
            !tmp.path().join("pnpm-workspace.yaml").exists(),
            "no root-only workspace for {package_json:?} / {modules_yaml:?}"
        );
        let warnings = warning_texts(&doc);
        assert!(
            warnings.contains("ERR_PNPM_ADDING_TO_ROOT")
                && warnings.contains(named)
                && warnings.contains("re-run `socket-patch scan --mode hosted`"),
            "{warnings}"
        );
    }

    // The upgrade: package.json now pins pnpm 11, which needs the setting;
    // the heal-on-rerun path creates the scaffold.
    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    pin_pnpm(tmp.path(), Some("9.15.9"), None);
    let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    assert!(!ws_path.exists());
    pin_pnpm(tmp.path(), Some("11.0.0"), None);
    let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(
        std::fs::read_to_string(&ws_path).unwrap(),
        "packages:\n  - '.'\ntrustLockfile: true\n"
    );
    let code = rollback_hosted(tmp.path(), &server).await;
    assert_eq!(code, 0, "rollback must restore the pnpm pin");
    assert!(!ws_path.exists(), "rollback removes the created scaffold");
}

/// The #734 gate keeps the scaffold whenever the project's pnpm may read
/// it: no pin, pnpm >= 10.5, or pins that disagree (a stale install record
/// beside a pnpm 11 pin). The detail names the `-w` caveat.
#[tokio::test]
#[serial]
async fn hosted_unknown_or_later_pnpm_still_gets_the_trust_scaffold() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;

    for (package_json, modules_yaml) in [
        (None, None),
        (None, Some("10.5.0")),
        (Some("11.0.0"), None),
        (Some("11.1.0"), Some("9.15.9")),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pnpm_project(tmp.path());
        pin_pnpm(tmp.path(), package_json, modules_yaml);

        let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
        assert_eq!(code, Some(0), "{doc}");
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("pnpm-workspace.yaml")).unwrap(),
            "packages:\n  - '.'\ntrustLockfile: true\n",
            "{package_json:?} / {modules_yaml:?}"
        );
        let warnings = warning_texts(&doc);
        assert!(warnings.contains("`pnpm add -w <pkg>`"), "{warnings}");
        // ... and the pin that avoids the file on pnpm 9.0–10.4.
        assert!(
            warnings.contains("pin that pnpm in package.json `packageManager`"),
            "{warnings}"
        );
    }
}

/// A pnpm workspace that keeps one lock per member
/// (`sharedWorkspaceLockfile: false`): `packages/a` depends on the patched
/// package directly, `packages/b` through `dep-b`, each through its own
/// lock and installed tree. `lock` renders a member's lock from its
/// importer block and the extra packages entries.
fn write_member_lock_workspace(
    root: &Path,
    workspace: &str,
    npmrc: &str,
    root_lock: Option<&str>,
    lock: impl Fn(&str, &str) -> String,
) {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "root", "private": true }"#,
    )
    .unwrap();
    std::fs::write(root.join("pnpm-workspace.yaml"), workspace).unwrap();
    std::fs::write(root.join(".npmrc"), npmrc).unwrap();
    if let Some(text) = root_lock {
        std::fs::write(root.join("pnpm-lock.yaml"), text).unwrap();
    }
    for (member, dep) in [("a", NAME), ("b", "dep-b")] {
        let dir = root.join("packages").join(member);
        let pkg = dir.join("node_modules").join(NAME);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(
                r#"{{ "name": "{member}", "version": "1.0.0", "dependencies": {{ "{dep}": "1.0.0" }} }}"#
            ),
        )
        .unwrap();
        std::fs::write(
            pkg.join("package.json"),
            format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
        )
        .unwrap();
        let version = if dep == NAME { VERSION } else { "1.0.0" };
        std::fs::write(dir.join("pnpm-lock.yaml"), lock(dep, version)).unwrap();
    }
}

/// A member's lockfileVersion 9.0 lock: `dep@version` is its importer's
/// direct dependency; the patched package is always resolved.
fn v9_member_lock(dep: &str, version: &str) -> String {
    let extra = if dep == NAME {
        String::new()
    } else {
        format!("  {dep}@{version}:\n    resolution: {{integrity: sha512-DEPb==}}\n\n")
    };
    format!(
        "lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      {dep}:
        specifier: {version}
        version: {version}

packages:

{extra}  {NAME}@{VERSION}:
    resolution: {{integrity: {UPSTREAM_SHA512}}}

snapshots:

  {NAME}@{VERSION}: {{}}
"
    )
}

/// #492: a hosted scan from the root of a `sharedWorkspaceLockfile: false`
/// workspace read only the root lock (`importers: .: {}`), redirected
/// nothing and reported success. Every member lock is now pinned, the trust
/// key goes to the root workspace file (the one pnpm reads), discovery sees
/// the member pins, and `rollback` restores every member lock byte for byte.
#[tokio::test]
#[serial]
async fn hosted_scan_pins_every_member_lock_with_shared_workspace_lockfile_false() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let ws = "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n";
    write_member_lock_workspace(
        root,
        ws,
        "shared-workspace-lockfile=false\n",
        Some("lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n"),
        v9_member_lock,
    );
    let locks = [
        root.join("packages/a/pnpm-lock.yaml"),
        root.join("packages/b/pnpm-lock.yaml"),
    ];
    let pristine: Vec<String> = locks
        .iter()
        .map(|l| std::fs::read_to_string(l).unwrap())
        .collect();
    let root_lock_before = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();

    let (code, doc) = run_hosted_json(root, &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(doc["status"], "success", "{doc}");
    assert_eq!(hosted_pin_count(&doc), 1, "{doc}");
    for lock in &locks {
        let text = std::fs::read_to_string(lock).unwrap();
        assert!(
            text.contains(&format!("tarball: {HOSTED_URL}")) && text.contains(PATCHED_SHA512),
            "{} must be pinned:\n{text}",
            lock.display()
        );
    }
    assert_eq!(
        std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap(),
        root_lock_before,
        "the root lock holds no instance and is left alone"
    );
    let warnings = warning_texts(&doc);
    assert!(
        !warnings.contains("no resolution for"),
        "no entry_not_found: {warnings}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("pnpm-workspace.yaml")).unwrap(),
        format!("{ws}trustLockfile: true\n"),
        "the trust key goes to the root file"
    );
    for member in ["a", "b"] {
        assert!(!root
            .join(format!("packages/{member}/pnpm-workspace.yaml"))
            .exists());
    }
    assert_no_ledger(root);

    // Discovery reads the member pins: rollback restores both locks.
    let code = rollback_hosted(root, &server).await;
    assert_eq!(code, 0, "rollback must restore the member pins");
    for (lock, before) in locks.iter().zip(&pristine) {
        assert_eq!(
            &std::fs::read_to_string(lock).unwrap(),
            before,
            "rollback restores {} byte for byte",
            lock.display()
        );
    }
}

/// Bugbot on #1007: pnpm reads `lockfileIncludeTarballUrl` (and the
/// registry) for a member lock (`sharedWorkspaceLockfile: false`) from the
/// workspace root's pnpm-workspace.yaml and `.npmrc`, never from the
/// member's directory. Rollback used to look beside the member lock, found
/// no settings there, and restored the entry without the `tarball:` pnpm
/// wrote.
#[tokio::test]
#[serial]
async fn rollback_reads_member_lock_settings_from_the_workspace_root() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let registry = format!("{}/npm-registry", server.uri());
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_member_lock_workspace(
        root,
        "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n\
         lockfileIncludeTarballUrl: true\n",
        "shared-workspace-lockfile=false\nlockfile-include-tarball-url=true\n",
        Some("lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n"),
        |dep, version| {
            v9_member_lock(dep, version)
                .replace(
                    &format!("integrity: {UPSTREAM_SHA512}}}"),
                    &format!(
                        "integrity: {UPSTREAM_SHA512}, \
                         tarball: {registry}/{NAME}/-/{NAME}-{VERSION}.tgz}}"
                    ),
                )
                .replace(
                    "integrity: sha512-DEPb==}",
                    &format!(
                        "integrity: sha512-DEPb==, tarball: {registry}/dep-b/-/dep-b-1.0.0.tgz}}"
                    ),
                )
        },
    );
    let lock = root.join("packages/a/pnpm-lock.yaml");
    let pristine = std::fs::read_to_string(&lock).unwrap();
    assert!(pristine.contains("tarball: "), "{pristine}");

    let (code, doc) = run_hosted_json(root, &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert!(
        std::fs::read_to_string(&lock)
            .unwrap()
            .contains(&format!("tarball: {HOSTED_URL}")),
        "{doc}"
    );
    let code = rollback_hosted(root, &server).await;
    assert_eq!(code, 0, "rollback must restore the member pins");
    assert_eq!(std::fs::read_to_string(&lock).unwrap(), pristine);
}

/// #492 on pnpm 7: `shared-workspace-lockfile=false` in `.npmrc` writes no
/// root lock at all, only lockfile 5.4 member locks. The run used to warn
/// `redirect_pnpm_no_lockfile` ("run `pnpm install`", which never writes a
/// root lock here) and succeed with nothing pinned.
#[tokio::test]
#[serial]
async fn hosted_scan_pins_pnpm7_member_locks_without_a_root_lock() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let v5 = |dep: &str, version: &str| {
        let extra = if dep == NAME {
            String::new()
        } else {
            format!("  /{dep}/{version}:\n    resolution: {{integrity: sha512-DEPb==}}\n    dev: false\n\n")
        };
        format!(
            "lockfileVersion: 5.4\n\nspecifiers:\n  {dep}: {version}\n\ndependencies:\n  \
             {dep}: {version}\n\npackages:\n\n{extra}  /{NAME}/{VERSION}:\n    \
             resolution: {{integrity: {UPSTREAM_SHA512}}}\n    dev: false\n"
        )
    };
    write_member_lock_workspace(
        root,
        "packages:\n  - packages/*\n",
        "shared-workspace-lockfile=false\n",
        None,
        v5,
    );
    let (code, doc) = run_hosted_json(root, &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(hosted_pin_count(&doc), 1, "{doc}");
    for member in ["a", "b"] {
        let text = std::fs::read_to_string(root.join(format!("packages/{member}/pnpm-lock.yaml")))
            .unwrap();
        assert!(text.contains(HOSTED_URL), "{member}:\n{text}");
    }
    let codes: Vec<&str> = doc["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|w| w["code"].as_str())
        .collect();
    assert!(
        !codes.contains(&"redirect_pnpm_no_lockfile")
            && !codes.contains(&"redirect_npm_no_lockfile")
            && !codes.contains(&"redirect_pnpm_entry_not_found"),
        "{codes:?}"
    );
    assert!(!root.join("pnpm-lock.yaml").exists());
}

/// #556: with `gitBranchLockfile` on, pnpm installs a branch from its own
/// `pnpm-lock.<branch>.yaml` whenever one exists. Hosted mode pinned the
/// stale `pnpm-lock.yaml` beside it and reported success while every fresh
/// install on the branch stayed upstream; with only the branch lock it said
/// "run `pnpm install`", which just rewrites the branch lock. Both now
/// refuse with `redirect_pnpm_git_branch_lockfile`, confirm nothing and
/// write nothing (a rewriter-level refusal: the run itself still exits 0,
/// like `redirect_pnpm_member_locks_unresolved`).
#[tokio::test]
#[serial]
async fn hosted_scan_refuses_a_git_branch_lockfile_project() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    for (case, root_lock, workspace, npmrc) in [
        (
            "both locks",
            true,
            "packages:\n  - '.'\ngitBranchLockfile: true\n",
            None,
        ),
        (
            "branch lock only",
            false,
            "packages:\n  - '.'\ngitBranchLockfile: true\n",
            None,
        ),
        (
            "pnpm 10 .npmrc",
            true,
            "packages:\n  - '.'\n",
            Some("git-branch-lockfile=true\n"),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pnpm_project(root);
        let lock = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
        std::fs::write(root.join("pnpm-lock.feature.yaml"), &lock).unwrap();
        if !root_lock {
            std::fs::remove_file(root.join("pnpm-lock.yaml")).unwrap();
        }
        std::fs::write(root.join("pnpm-workspace.yaml"), workspace).unwrap();
        if let Some(npmrc) = npmrc {
            std::fs::write(root.join(".npmrc"), npmrc).unwrap();
        }
        let pkg = std::fs::read_to_string(root.join("package.json")).unwrap();

        let (code, doc) = run_hosted_json(root, &server.uri());
        assert_eq!(code, Some(0), "{case}: {doc}");
        assert_eq!(hosted_pin_count(&doc), 0, "{case}: {doc}");
        assert_eq!(
            doc["redirect"]["rewrittenFiles"],
            serde_json::json!([]),
            "{case}"
        );
        let codes: Vec<&str> = doc["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|w| w["code"].as_str())
            .collect();
        assert!(
            codes.contains(&"redirect_pnpm_git_branch_lockfile")
                && !codes.contains(&"redirect_pnpm_no_lockfile"),
            "{case}: {codes:?}"
        );
        assert!(
            warning_texts(&doc).contains("pnpm-lock.feature.yaml"),
            "{case}: {doc}"
        );
        if root_lock {
            assert_eq!(
                std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap(),
                lock,
                "{case}: the stale root lock is left alone"
            );
        }
        assert_eq!(
            std::fs::read_to_string(root.join("pnpm-lock.feature.yaml")).unwrap(),
            lock,
            "{case}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("pnpm-workspace.yaml")).unwrap(),
            workspace,
            "{case}: no trust key"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("package.json")).unwrap(),
            pkg,
            "{case}"
        );
        assert_no_ledger(root);
    }
}

/// [`run_hosted_json`] with pnpm's `lockfile` / `package-lock` /
/// `git-branch-lockfile` environment spellings cleared and then `env` set.
fn run_hosted_json_env(
    cwd: &Path,
    api_url: &str,
    env: &[(&str, &str)],
) -> (Option<i32>, serde_json::Value) {
    let mut cmd = scrubbed_cli();
    for prefix in ["npm_config_", "pnpm_config_"] {
        for key in ["lockfile", "package_lock", "git_branch_lockfile"] {
            cmd.env_remove(format!("{prefix}{key}"));
        }
    }
    cmd.envs(env.iter().copied());
    let out = cmd
        .args([
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            cwd.to_str().unwrap(),
            "--api-url",
            api_url,
            "--org",
            ORG,
            "--api-token",
            "fake",
        ])
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let doc = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("stdout must be the JSON envelope ({e});\nstdout=\n{stdout}\nstderr=\n{stderr}")
    });
    (out.status.code(), doc)
}

/// #1460: each pnpm major reads one family of environment variables,
/// `npm_config_*` on pnpm 10 and older and `pnpm_config_*` on pnpm 11 and
/// newer. A setting in the family the project's pnpm ignores (e.g. the
/// `npm_config_package_lock=` that `npx` exports from an npm-era `.npmrc`
/// on a pnpm 12 project) used to refuse with
/// `redirect_pnpm_lockfile_disabled` / `redirect_pnpm_git_branch_lockfile`
/// and leave the lock unpinned; it now pins. The family that major reads
/// still refuses.
#[tokio::test]
#[serial]
async fn hosted_scan_reads_pnpm_env_settings_for_the_project_pnpm_major() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    const OFF: &str = "redirect_pnpm_lockfile_disabled";
    const BRANCH: &str = "redirect_pnpm_git_branch_lockfile";
    for (pm, var, value, refusal) in [
        ("pnpm@12.11.2", "npm_config_package_lock", "", None),
        ("pnpm@12.11.2", "npm_config_lockfile", "false", None),
        ("pnpm@11.28.3", "npm_config_lockfile", "false", None),
        ("pnpm@10.34.6", "pnpm_config_lockfile", "false", None),
        ("pnpm@9.15.9", "pnpm_config_lockfile", "false", None),
        (
            "pnpm@12.11.2",
            "npm_config_git_branch_lockfile",
            "true",
            None,
        ),
        (
            "pnpm@10.34.6",
            "pnpm_config_git_branch_lockfile",
            "true",
            None,
        ),
        // Controls: the family the major reads.
        ("pnpm@11.28.3", "pnpm_config_lockfile", "false", Some(OFF)),
        ("pnpm@10.34.6", "npm_config_lockfile", "false", Some(OFF)),
        (
            "pnpm@12.11.2",
            "pnpm_config_git_branch_lockfile",
            "true",
            Some(BRANCH),
        ),
        (
            "pnpm@10.34.6",
            "npm_config_git_branch_lockfile",
            "true",
            Some(BRANCH),
        ),
    ] {
        let case = format!("{pm} {var}={value}");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pnpm_project(root);
        std::fs::write(
            root.join("package.json"),
            format!(
                r#"{{ "name": "consumer", "version": "0.0.0", "packageManager": "{pm}", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
            ),
        )
        .unwrap();
        // A leftover branch lock: live only while the setting is on.
        let lock = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
        std::fs::write(root.join("pnpm-lock.feature.yaml"), &lock).unwrap();

        let (code, doc) = run_hosted_json_env(root, &server.uri(), &[(var, value)]);
        assert_eq!(code, Some(0), "{case}: {doc}");
        let codes: Vec<&str> = doc["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|w| w["code"].as_str())
            .collect();
        match refusal {
            Some(refusal) => {
                assert_eq!(hosted_pin_count(&doc), 0, "{case}: {doc}");
                assert!(codes.contains(&refusal), "{case}: {codes:?}");
                assert!(warning_texts(&doc).contains(var), "{case}: {doc}");
                assert_eq!(
                    std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap(),
                    lock,
                    "{case}"
                );
            }
            None => {
                assert_eq!(hosted_pin_count(&doc), 1, "{case}: {doc}");
                assert!(
                    !codes.contains(&OFF) && !codes.contains(&BRANCH),
                    "{case}: {codes:?}"
                );
                let pinned = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
                assert!(pinned.contains(HOSTED_URL), "{case}: {pinned}");
            }
        }
    }
}

/// #1094: an npm workspace member holding a stray `package-lock.json` /
/// `npm-shrinkwrap.json` of its own (one npm never reads; members install
/// from the root lock) used to skip the #884 refusal. `scan` and `get`
/// pinned the ignored member lock and exited 0. They now refuse, name the
/// root lock and the ignored member lock, and leave both untouched.
#[tokio::test]
#[serial]
async fn hosted_scan_from_npm_member_with_stray_lock_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    for (root_lock, member_lock) in [
        ("package-lock.json", "package-lock.json"),
        ("package-lock.json", "npm-shrinkwrap.json"),
        ("npm-shrinkwrap.json", "package-lock.json"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let member = write_package_json_workspace(tmp.path(), root_lock, false);
        let stray = member.join(member_lock);
        let stray_text = serde_json::json!({
            "name": "a", "version": "1.0.0", "lockfileVersion": 3,
            "packages": {
                "": { "name": "a", "version": "1.0.0", "dependencies": { NAME: VERSION } },
                format!("node_modules/{NAME}"): {
                    "version": VERSION,
                    "resolved": format!("https://registry.npmjs.org/{NAME}/-/{NAME}-{VERSION}.tgz"),
                    "integrity": "sha512-orig=="
                }
            }
        })
        .to_string();
        std::fs::write(&stray, &stray_text).unwrap();
        let lock = tmp.path().join(root_lock);
        let before = std::fs::read_to_string(&lock).unwrap();
        let case = format!("root {root_lock}, member {member_lock}");

        for args in [
            vec!["scan", "--mode", "hosted"],
            vec!["get", UUID, "--mode", "hosted"],
        ] {
            let out = scrubbed_cli()
                .args(&args)
                .args([
                    "--json",
                    "--yes",
                    "--cwd",
                    member.to_str().unwrap(),
                    "--api-url",
                    &server.uri(),
                    "--org",
                    ORG,
                    "--api-token",
                    "fake",
                ])
                .output()
                .expect("run socket-patch");
            let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
                panic!(
                    "{case} {args:?}: output is not JSON ({e}):\n{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
            });
            let case = format!("{case} {args:?}");
            assert_refused_workspace_lock_elsewhere(
                &case,
                out.status.code(),
                &doc,
                &lock,
                &before,
                &member,
            );
            let message = doc["error"]["message"].as_str().unwrap_or_default();
            assert!(message.contains(member_lock), "{case}: {message}");
            assert_eq!(
                std::fs::read_to_string(&stray).unwrap(),
                stray_text,
                "{case}: the stray member lock is untouched"
            );
            assert!(!member.join(".npmrc").exists(), "{case}");
        }
    }
}

/// #1101 (Bun), #1134 / #1542 (vlt): a workspace member holding a stray
/// `bun.lock` / `bun.lockb` / `vlt-lock.json` of its own (one its manager
/// never reads; members install from the root lock) used to skip the
/// #884 / #942 refusal. `scan` and `get` pinned the ignored member lock
/// and exited 0. They now refuse, name the root lock and the ignored
/// member lock, and leave both untouched.
#[tokio::test]
#[serial]
async fn hosted_scan_from_bun_or_vlt_member_with_stray_lock_refuses() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let bun_text = format!(
        "{{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {{ \"\": {{ \"name\": \"a\", \
         \"dependencies\": {{ \"{NAME}\": \"{VERSION}\" }} }} }},\n  \"packages\": {{\n    \
         \"{NAME}\": [\"{NAME}@{VERSION}\", \"\", {{}}, \"{UPSTREAM_SHA512}\"],\n  }}\n}}\n"
    );
    let vlt_text = format!(
        "{{\"lockfileVersion\":1,\"options\":{{}},\"nodes\":{{\"~npm~{NAME}@{VERSION}\":\
         [0,\"{NAME}\",\"{UPSTREAM_SHA512}\"]}},\"edges\":{{\"file~_d {NAME}\":\"prod {VERSION} \
         ~npm~{NAME}@{VERSION}\"}}}}"
    );
    for (root_lock, vlt_json, member_lock, member_text) in [
        ("bun.lock", None, "bun.lock", bun_text.as_str()),
        ("bun.lock", None, "bun.lockb", "binary"),
        ("bun.lockb", None, "bun.lock", bun_text.as_str()),
        ("vlt-lock.json", None, "vlt-lock.json", vlt_text.as_str()),
        (
            "vlt-lock.json",
            Some(r#"{"workspaces":"packages/*"}"#),
            "vlt-lock.json",
            vlt_text.as_str(),
        ),
        // #1542: vlt lists members through extglobs too.
        (
            "vlt-lock.json",
            Some(r#"{"workspaces":["packages/+(a|b)"]}"#),
            "vlt-lock.json",
            vlt_text.as_str(),
        ),
        (
            "vlt-lock.json",
            Some(r#"{"workspaces":["packages/@(a|b)"]}"#),
            "vlt-lock.json",
            vlt_text.as_str(),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let member = write_package_json_workspace(tmp.path(), root_lock, false);
        if let Some(text) = vlt_json {
            std::fs::write(tmp.path().join("vlt.json"), text).unwrap();
        }
        let stray = member.join(member_lock);
        std::fs::write(&stray, member_text).unwrap();
        let lock = tmp.path().join(root_lock);
        let before = std::fs::read_to_string(&lock).unwrap();
        let case = format!("root {root_lock} (vlt.json {vlt_json:?}), member {member_lock}");

        for args in [
            vec!["scan", "--mode", "hosted"],
            vec!["get", UUID, "--mode", "hosted"],
        ] {
            let out = scrubbed_cli()
                .args(&args)
                .args([
                    "--json",
                    "--yes",
                    "--cwd",
                    member.to_str().unwrap(),
                    "--api-url",
                    &server.uri(),
                    "--org",
                    ORG,
                    "--api-token",
                    "fake",
                ])
                .output()
                .expect("run socket-patch");
            let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
                panic!(
                    "{case} {args:?}: output is not JSON ({e}):\n{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
            });
            let case = format!("{case} {args:?}");
            assert_refused_workspace_lock_elsewhere(
                &case,
                out.status.code(),
                &doc,
                &lock,
                &before,
                &member,
            );
            let message = doc["error"]["message"].as_str().unwrap_or_default();
            assert!(
                message.contains(member_lock) && message.contains("ignores"),
                "{case}: {message}"
            );
            assert_eq!(
                std::fs::read_to_string(&stray).unwrap(),
                member_text,
                "{case}: the stray member lock is untouched"
            );
        }
    }
}

/// #1631: Bun's `packages/*` never lists a directory that starts with `.`,
/// so a project in `packages/.tools` with its own `bun.lock` is not a
/// member: Bun installs it from that lock. A hosted `scan` from it refused
/// with `redirect_workspace_lockfile_elsewhere`; it now pins its own lock
/// and leaves the root's untouched.
#[tokio::test]
#[serial]
async fn hosted_scan_from_bun_dot_directory_project_pins_its_own_lock() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;
    let bun_text = format!(
        "{{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {{ \"\": {{ \"name\": \"tools\", \
         \"dependencies\": {{ \"{NAME}\": \"{VERSION}\" }} }} }},\n  \"packages\": {{\n    \
         \"{NAME}\": [\"{NAME}@{VERSION}\", \"\", {{}}, \"{UPSTREAM_SHA512}\"],\n  }}\n}}\n"
    );
    for root_lock in ["bun.lock", "bun.lockb"] {
        let tmp = tempfile::tempdir().unwrap();
        write_package_json_workspace(tmp.path(), root_lock, false);
        let project = tmp.path().join("packages/.tools");
        let pkg = project.join("node_modules").join(NAME);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            project.join("package.json"),
            format!(
                r#"{{ "name": "tools", "private": true, "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
            ),
        )
        .unwrap();
        std::fs::write(
            pkg.join("package.json"),
            format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
        )
        .unwrap();
        let own = project.join("bun.lock");
        std::fs::write(&own, &bun_text).unwrap();
        let root = tmp.path().join(root_lock);
        let root_before = std::fs::read(&root).unwrap();

        let (code, doc) = run_hosted_json(&project, &server.uri());
        assert_eq!(code, Some(0), "root {root_lock}: {doc:#}");
        assert_eq!(hosted_pin_count(&doc), 1, "root {root_lock}: {doc:#}");
        assert_ne!(
            std::fs::read_to_string(&own).unwrap(),
            bun_text,
            "root {root_lock}: the project's own bun.lock is pinned"
        );
        assert_eq!(
            std::fs::read(&root).unwrap(),
            root_before,
            "root {root_lock}: the root lock is untouched"
        );
    }
}

/// How many hosted pins the run wrote (would write, on a dry run): the
/// envelope's `applied` / `verified` events tagged `details.mode: "hosted"`
/// (v5.0: replaces `redirect.redirected`).
fn hosted_pin_count(doc: &serde_json::Value) -> u64 {
    doc["events"]
        .as_array()
        .unwrap_or_else(|| panic!("no events: {doc:#}"))
        .iter()
        .filter(|e| {
            e["details"]["mode"] == "hosted"
                && (e["action"] == "applied" || e["action"] == "verified")
        })
        .count() as u64
}

/// #935: one workspace member depends on the registry release and another
/// on a `file:` copy of the same `name@version` (an unpacked directory, or
/// a tarball whose lock entry records the version). pnpm installs that copy
/// from the user's source whatever the registry entry's `resolution:` says.
/// The scan pins the registry entry, like npm and yarn classic do, and names
/// the unpatched copy with `redirect_copy_unpatched`. Before the fix it
/// pinned silently, and only a later `vex` said anything about the copy.
async fn assert_file_copy_is_named(copy_key: &str, copy_entry: &str, spec: &str) {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_file_copy_project(root, copy_key, copy_entry, spec);

    let (code, doc) = run_hosted_json(root, &server.uri());
    assert_eq!(code, Some(0), "{copy_key}: {doc}");
    let lock = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
    assert!(
        lock.contains(&format!("tarball: {HOSTED_URL}")),
        "{copy_key}: the registry entry is pinned: {lock}"
    );
    fn named<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a serde_json::Value>) {
        match v {
            serde_json::Value::Object(m) => {
                if m.values().any(|x| x == "redirect_copy_unpatched") {
                    out.push(v);
                }
                m.values().for_each(|x| named(x, out));
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| named(x, out)),
            _ => {}
        }
    }
    let mut warnings = Vec::new();
    named(&doc, &mut warnings);
    assert_eq!(
        warnings.len(),
        1,
        "{copy_key}: exactly one warning names the copy: {doc}"
    );
    let detail = warnings[0].to_string();
    assert!(
        detail.contains(&format!("`{NAME}@{copy_key}`")) && detail.contains("UNPATCHED"),
        "{copy_key}: the warning names the lock entry: {detail}"
    );
}

#[tokio::test]
#[serial]
async fn hosted_pnpm_file_directory_copy_is_named() {
    assert_file_copy_is_named(
        &format!("file:forks/{NAME}"),
        &format!("    resolution: {{directory: forks/{NAME}, type: directory}}\n"),
        &format!("file:../../forks/{NAME}"),
    )
    .await;
}

#[tokio::test]
#[serial]
async fn hosted_pnpm_file_tarball_copy_is_named() {
    assert_file_copy_is_named(
        &format!("file:forks/{NAME}-{VERSION}.tgz"),
        &format!(
            "    resolution: {{integrity: {UPSTREAM_SHA512}, tarball: file:forks/{NAME}-{VERSION}.tgz}}\n    version: {VERSION}\n"
        ),
        &format!("file:../../forks/{NAME}-{VERSION}.tgz"),
    )
    .await;
}

/// #2592: the registry release is a pnpm config dependency (the env
/// lockfile document) and the project document installs only a `file:`
/// copy of the same `name@version`. The scan leaves the env document as
/// pnpm wrote it (a current pnpm refuses to run over a config dependency
/// whose tarball is not the registry's), pins nothing, and names the
/// config dependency with `redirect_pnpm_config_dependency_unpatched`.
#[tokio::test]
#[serial]
async fn hosted_pnpm_config_dependency_is_left_on_the_registry() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let copy_key = format!("file:forks/{NAME}");
    write_file_copy_project(
        root,
        &copy_key,
        &format!("    resolution: {{directory: forks/{NAME}, type: directory}}\n"),
        &format!("file:../../forks/{NAME}"),
    );
    std::fs::remove_dir_all(root.join("packages").join("a")).unwrap();
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        format!(
            "---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies:
      {NAME}:
        specifier: {VERSION}
        version: {VERSION}

packages:

  {NAME}@{VERSION}:
    resolution: {{integrity: {UPSTREAM_SHA512}}}

---
lockfileVersion: '9.0'

importers:
  .: {{}}
  packages/b:
    dependencies:
      {NAME}:
        specifier: file:../../forks/{NAME}
        version: {copy_key}

packages:
  {NAME}@{copy_key}:
    resolution: {{directory: forks/{NAME}, type: directory}}

snapshots:
  {NAME}@{copy_key}: {{}}
"
        ),
    )
    .unwrap();

    let lock_before = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();

    let (code, doc) = run_hosted_json(root, &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(
        std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap(),
        lock_before,
        "the config dependency is not pinned"
    );
    let named = doc["warnings"].as_array().unwrap().iter().any(|w| {
        w["code"] == "redirect_pnpm_config_dependency_unpatched"
            && w["detail"]
                .as_str()
                .is_some_and(|d| d.contains(&format!("{NAME}@{VERSION}")))
    });
    assert!(named, "the config dependency is named: {doc:#}");
    let skipped = doc["events"].as_array().unwrap().iter().any(|e| {
        e["action"] == "skipped" && e["purl"] == format!("pkg:npm/{NAME}@{VERSION}").as_str()
    });
    assert!(skipped, "the patch is skipped: {doc:#}");
}

/// #2592: a lock a release before it scanned, with the release a config
/// dependency only. The env document's entry is pinned to the hosted
/// patch and the project document has no entry of it. A current pnpm does
/// not install that pin (it refuses to run), so the scan does not report
/// it as a pin of its own: the patch is skipped, the pin is named with
/// the rollback that restores it, and no `trustLockfile` is written for
/// it. The lock is left as it was.
#[tokio::test]
#[serial]
async fn hosted_pnpm_config_dependency_pin_of_an_earlier_release_is_not_confirmed() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "root", "version": "0.0.0", "private": true }"#,
    )
    .unwrap();
    let lock = format!(
        "---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies:
      {NAME}:
        specifier: {VERSION}
        version: {VERSION}

packages:

  {NAME}@{VERSION}:
    resolution: {{integrity: {PATCHED_SHA512}, tarball: {HOSTED_URL}}}

snapshots:

  {NAME}@{VERSION}: {{}}

---
lockfileVersion: '9.0'

importers:

  .: {{}}
"
    );
    std::fs::write(root.join("pnpm-lock.yaml"), &lock).unwrap();

    let (code, doc) = run_hosted_json(root, &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(
        std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap(),
        lock,
        "the scan leaves the earlier pin for the rollback"
    );
    assert!(
        !root.join("pnpm-workspace.yaml").exists(),
        "no trust config for a pin pnpm does not install: {doc:#}"
    );
    let named = doc["warnings"].as_array().unwrap().iter().any(|w| {
        w["code"] == "redirect_pnpm_config_dependency_pinned"
            && w["detail"]
                .as_str()
                .is_some_and(|d| d.contains(&format!("socket-patch rollback {PURL}")))
    });
    assert!(named, "the pin and its rollback are named: {doc:#}");
    assert_eq!(doc["summary"]["applied"], 0, "{doc:#}");
    let skipped = doc["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "skipped" && e["purl"] == PURL);
    assert!(skipped, "the patch is skipped: {doc:#}");
}

/// The #935 workspace: member `a` depends on the registry release, member
/// `b` on the `file:` copy `copy_key` (spelled `spec` in its manifest).
fn write_file_copy_project(root: &Path, copy_key: &str, copy_entry: &str, spec: &str) {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "root", "version": "0.0.0", "private": true }"#,
    )
    .unwrap();
    std::fs::write(
        root.join("pnpm-workspace.yaml"),
        "packages:\n  - packages/*\n",
    )
    .unwrap();
    for (member, dep) in [("a", VERSION.to_string()), ("b", spec.to_string())] {
        let dir = root.join("packages").join(member);
        std::fs::create_dir_all(dir.join("node_modules").join(NAME)).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(
                r#"{{ "name": "{member}", "version": "0.0.0", "dependencies": {{ "{NAME}": "{dep}" }} }}"#
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules").join(NAME).join("package.json"),
            format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
        )
        .unwrap();
    }
    std::fs::create_dir_all(root.join("forks").join(NAME)).unwrap();
    std::fs::write(
        root.join("forks").join(NAME).join("package.json"),
        format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
    )
    .unwrap();
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        format!(
            "lockfileVersion: '9.0'

importers:
  .: {{}}
  packages/a:
    dependencies:
      {NAME}:
        specifier: {VERSION}
        version: {VERSION}
  packages/b:
    dependencies:
      {NAME}:
        specifier: {spec}
        version: {copy_key}

packages:
  {NAME}@{VERSION}:
    resolution: {{integrity: {UPSTREAM_SHA512}}}
  {NAME}@{copy_key}:
{copy_entry}
snapshots:
  {NAME}@{VERSION}: {{}}
  {NAME}@{copy_key}: {{}}
"
        ),
    )
    .unwrap();
}

/// What agent mode left in `root`: a manifest record for the fixture
/// package at a patch the hosted pin replaced. Returns the manifest path.
fn write_replaced_agent_record(root: &Path) -> std::path::PathBuf {
    let dir = root.join(".socket");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("manifest.json");
    let manifest = serde_json::json!({ "patches": { PURL: {
        "uuid": "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a",
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": { "package/index.js": {
            "beforeHash": "a".repeat(64),
            "afterHash": "b".repeat(64),
        } },
        "vulnerabilities": {},
        "description": "agent-mode fixture",
        "license": "MIT",
        "tier": "free",
    } } });
    std::fs::write(&path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    path
}

/// The pin beside a `file:` copy leaves member b's copy unpatched, so the
/// agent-mode record of the package stays for `apply` to work from, even
/// though it names a patch the pin replaced. The same record in a project
/// with no such copy goes with the pin. Both runs name the fixture's host
/// as the patch server, so the lockfile walk reads the pin.
#[tokio::test]
#[serial]
async fn hosted_pnpm_file_copy_keeps_the_agent_record_of_the_package() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    let host = [("SOCKET_PATCH_SERVER_URL", "https://patch.test")];

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_file_copy_project(
        root,
        &format!("file:forks/{NAME}"),
        &format!("    resolution: {{directory: forks/{NAME}, type: directory}}\n"),
        &format!("file:../../forks/{NAME}"),
    );
    let manifest = write_replaced_agent_record(root);
    let before = std::fs::read_to_string(&manifest).unwrap();
    let (code, doc) = run_hosted_json_env(root, &server.uri(), &host);
    assert_eq!(code, Some(0), "{doc}");
    let lock = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
    assert!(lock.contains(HOSTED_URL), "the registry entry is pinned");
    assert_eq!(
        std::fs::read_to_string(&manifest).unwrap(),
        before,
        "the record stays beside an unpatched copy: {doc}"
    );

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_pnpm_project(root);
    let manifest = write_replaced_agent_record(root);
    let (code, doc) = run_hosted_json_env(root, &server.uri(), &host);
    assert_eq!(code, Some(0), "{doc}");
    let lock = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
    assert!(lock.contains(HOSTED_URL), "the registry entry is pinned");
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();
    assert_eq!(
        after,
        serde_json::json!({ "patches": {} }),
        "with no copy beside the pin the record goes: {doc}"
    );
}

/// #935: the in-run VEX of the same scan must not attest the package. The
/// pin is written, but member b installs the `file:` copy unpatched.
#[tokio::test]
#[serial]
async fn hosted_pnpm_file_copy_is_not_attested_by_the_in_run_vex() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_view(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_file_copy_project(
        root,
        &format!("file:forks/{NAME}"),
        &format!("    resolution: {{directory: forks/{NAME}, type: directory}}\n"),
        &format!("file:../../forks/{NAME}"),
    );
    let vex_path = root.join("out.vex.json");
    let mut args = hosted_args(root, server.uri());
    args.vex = socket_patch_cli::commands::vex::VexEmbedArgs {
        vex: Some(vex_path.clone()),
        vex_product: Some("pkg:npm/root@0.0.0".to_string()),
        ..Default::default()
    };
    run(args).await;

    let lock = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
    assert!(
        lock.contains(&format!("tarball: {HOSTED_URL}")),
        "the registry entry is pinned: {lock}"
    );
    let statements = std::fs::read_to_string(&vex_path)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|doc| doc["statements"].as_array().cloned())
        .unwrap_or_default();
    assert!(
        statements.iter().all(|st| st["status"] != "not_affected"),
        "nothing is attested while the file: copy stays unpatched: {statements:?}"
    );
}

// ── #1268: trust cleanup over `sharedWorkspaceLockfile: false` member locks ──

/// Run `rollback --json --yes [extra]` as a hermetic subprocess against the
/// mocked npm registry and parse the envelope back (an in-process `run`
/// prints to the real stdout, which the test can't read). Returns
/// (exit code, run-level warning codes, envelope).
fn rollback_subprocess(
    cwd: &Path,
    server: &MockServer,
    extra: &[&str],
) -> (i32, Vec<String>, serde_json::Value) {
    let out = hermetic::binary_command()
        .env_remove("npm_config_registry")
        .env_remove("NPM_CONFIG_REGISTRY")
        .env(
            "SOCKET_NPM_REGISTRY",
            format!("{}/npm-registry", server.uri()),
        )
        .args([
            "rollback",
            "--json",
            "--yes",
            "--patch-server-url",
            "https://patch.test",
            "--cwd",
            cwd.to_str().unwrap(),
        ])
        .args(extra)
        .output()
        .expect("run socket-patch");
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "rollback --json stdout must be a JSON envelope: {e}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let codes = envelope["warnings"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|w| w["code"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    (out.status.code().unwrap_or(-1), codes, envelope)
}

/// Serve the npm registry's version document for `name@version`.
async fn mock_registry_version(server: &MockServer, name: &str, version: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/npm-registry/{name}/{version}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": name,
            "version": version,
            "dist": {
                "tarball": format!("{}/npm-registry/{name}/-/{name}-{version}.tgz", server.uri()),
                "integrity": UPSTREAM_SHA512,
            }
        })))
        .mount(server)
        .await;
}

/// A lockfileVersion 9.0 lock whose `.` importer depends on `name@version`,
/// resolved by `resolution`.
fn single_dep_lock(name: &str, version: &str, resolution: &str) -> String {
    format!(
        "lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      {name}:
        specifier: {version}
        version: {version}

packages:
  {name}@{version}:
    resolution: {resolution}

snapshots:
  {name}@{version}: {{}}
"
    )
}

/// #1268: in a `sharedWorkspaceLockfile: false` workspace hosted mode pins
/// the member's own `packages/a/pnpm-lock.yaml` and adds `trustLockfile:
/// true` to the root `pnpm-workspace.yaml`. Once rollback restores that
/// member lock no lock is hosted any more, so the line the user's file
/// keeps must be reported with `pnpm_trust_lockfile_left`, exactly as for a
/// shared root lock.
#[tokio::test]
#[serial]
async fn issue_1268_rollback_of_a_member_lock_warns_trust_lockfile_left() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;
    mock_registry_version(&server, NAME, VERSION).await;
    // pnpm 10+ read the setting from the workspace file; pnpm 9 from `.npmrc`.
    for (user_ws, npmrc) in [
        (
            "packages:\n  - packages/*\nsharedWorkspaceLockfile: false\n",
            None,
        ),
        (
            "packages:\n  - packages/*\n",
            Some("shared-workspace-lockfile=false\n"),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(
            root.join("package.json"),
            r#"{ "name": "root", "version": "1.0.0", "private": true }"#,
        )
        .unwrap();
        std::fs::write(root.join("pnpm-workspace.yaml"), user_ws).unwrap();
        if let Some(npmrc) = npmrc {
            std::fs::write(root.join(".npmrc"), npmrc).unwrap();
        }
        let member = root.join("packages/a");
        let pkg = member.join("node_modules").join(NAME);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            member.join("package.json"),
            format!(r#"{{ "name": "a", "version": "1.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#),
        )
        .unwrap();
        std::fs::write(
            pkg.join("package.json"),
            format!(r#"{{ "name": "{NAME}", "version": "{VERSION}" }}"#),
        )
        .unwrap();
        let pristine = single_dep_lock(NAME, VERSION, &format!("{{integrity: {UPSTREAM_SHA512}}}"));
        std::fs::write(member.join("pnpm-lock.yaml"), &pristine).unwrap();

        let code = run(hosted_args(root, server.uri())).await;
        assert_eq!(code, 0, "scan --mode hosted should succeed");
        assert!(
            std::fs::read_to_string(member.join("pnpm-lock.yaml"))
                .unwrap()
                .contains(HOSTED_URL),
            "the member lock is pinned"
        );
        let ws = std::fs::read_to_string(root.join("pnpm-workspace.yaml")).unwrap();
        assert_eq!(ws, format!("{user_ws}trustLockfile: true\n"));

        let (code, warnings, envelope) = rollback_subprocess(root, &server, &[]);
        assert_eq!(code, 0, "rollback restores the member pin: {envelope}");
        assert_eq!(
            std::fs::read_to_string(member.join("pnpm-lock.yaml")).unwrap(),
            pristine,
            "the member lock is restored byte for byte"
        );
        assert!(
            warnings.contains(&"pnpm_trust_lockfile_left".to_string()),
            "the trust line left in the user's file must be reported for {user_ws:?}: {envelope}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("pnpm-workspace.yaml")).unwrap(),
            ws,
            "a user-authored workspace file is never edited by the restore"
        );
    }
}

/// #1268: the trust setting is still needed while any lock of the
/// workspace stays hosted. A scoped rollback that restores the root lock
/// while a member's own lock keeps its hosted pin must not report the
/// setting as unneeded.
#[tokio::test]
#[serial]
async fn issue_1268_member_lock_still_hosted_keeps_trust_without_warning() {
    const OTHER: &str = "other-pkg";
    const OTHER_VERSION: &str = "2.0.0";
    const OTHER_HOSTED_URL: &str = "https://patch.test/patch/npm/other-pkg/2.0.0/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/other-pkg-2.0.0.tgz";
    let server = MockServer::start().await;
    mock_registry_version(&server, NAME, VERSION).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        format!(r#"{{ "name": "root", "version": "1.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#),
    )
    .unwrap();
    let ws = "packages:\n  - packages/*\nsharedWorkspaceLockfile: false\ntrustLockfile: true\n";
    std::fs::write(root.join("pnpm-workspace.yaml"), ws).unwrap();
    let hosted = |url: &str| format!("{{integrity: {PATCHED_SHA512}, tarball: {url}}}");
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        single_dep_lock(NAME, VERSION, &hosted(HOSTED_URL)),
    )
    .unwrap();
    let member = root.join("packages/a");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::write(
        member.join("package.json"),
        format!(r#"{{ "name": "a", "version": "1.0.0", "dependencies": {{ "{OTHER}": "{OTHER_VERSION}" }} }}"#),
    )
    .unwrap();
    let member_lock = single_dep_lock(OTHER, OTHER_VERSION, &hosted(OTHER_HOSTED_URL));
    std::fs::write(member.join("pnpm-lock.yaml"), &member_lock).unwrap();

    let (code, warnings, envelope) = rollback_subprocess(root, &server, &[PURL]);
    assert_eq!(
        code, 0,
        "the scoped rollback restores the root pin: {envelope}"
    );
    assert!(
        !std::fs::read_to_string(root.join("pnpm-lock.yaml"))
            .unwrap()
            .contains(HOSTED_URL),
        "the root pin is restored"
    );
    assert_eq!(
        std::fs::read_to_string(member.join("pnpm-lock.yaml")).unwrap(),
        member_lock,
        "the out-of-scope member pin is left hosted"
    );
    assert!(
        !warnings.contains(&"pnpm_trust_lockfile_left".to_string()),
        "a hosted member lock still needs the trust setting: {envelope}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("pnpm-workspace.yaml")).unwrap(),
        ws,
        "the workspace file is left as it was"
    );
}

/// A package the project patches itself with pnpm's `patchedDependencies`
/// is never pinned by default (the consent gate skips it), and only the
/// explicit `--allow-patch-conflicts` override pins it. pnpm then applies
/// the user's diff on top of the hosted tarball, so the install never runs
/// the Socket patch alone: lockfile discovery keeps the pin as a ref (so
/// `rollback` restores it) but marks it unattested, and `vex` omits it.
#[tokio::test]
#[serial]
async fn hosted_pins_a_pnpm_patched_dependency_only_with_explicit_consent() {
    use socket_patch_core::vex::discover::{
        discover_patched_refs_with, DiscoverOptions, UnattestedKind,
    };

    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pnpm_project(tmp.path());
    let workspace = format!(
        "packages:\n  - '.'\npatchedDependencies:\n  {NAME}@{VERSION}: patches/{NAME}.patch\n"
    );
    std::fs::write(tmp.path().join("pnpm-workspace.yaml"), &workspace).unwrap();
    let pristine = std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap();

    // Default: skipped, nothing written.
    let code = run(hosted_args(tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "a user-patch skip alone exits 0");
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap(),
        pristine,
        "the user-patched package is left on its registry entry"
    );

    // Explicit consent: pinned.
    let mut args = hosted_args(tmp.path(), server.uri());
    args.common.allow_patch_conflicts = true;
    let code = run(args).await;
    assert_eq!(code, 0, "the consented run succeeds");
    let lock = std::fs::read_to_string(tmp.path().join("pnpm-lock.yaml")).unwrap();
    assert!(
        lock.contains(&format!("tarball: {HOSTED_URL}")),
        "--allow-patch-conflicts pins the package; got:\n{lock}"
    );

    // ...but the pin is never attested while pnpm stacks the user's patch.
    let out = discover_patched_refs_with(
        tmp.path(),
        &DiscoverOptions {
            patch_server_origins: vec!["https://patch.test".to_string()],
        },
    )
    .await;
    assert!(
        out.refs.iter().any(|r| r.purl == PURL && r.uuid == UUID),
        "the pin stays a ref: {:?}",
        out.refs
    );
    let marked: Vec<_> = out
        .unattested
        .iter()
        .filter(|u| u.kind == UnattestedKind::UserPatchedDependency)
        .map(|u| (u.purl.as_str(), u.uuid.as_str()))
        .collect();
    assert_eq!(marked, [(PURL, UUID)], "{:#?}", out.unattested);
    assert!(
        out.unattested[0].detail.contains("pnpm-workspace.yaml"),
        "{}",
        out.unattested[0].detail
    );
}

// ── pnpm named registry ──────────────────────────────────────────────────

/// The name of the fixture patch's registry: `socket-` and the first
/// eight digits of the patch UUID.
const ALIAS: &str = "socket-11111111";

/// The registry address the reference result of the fixture's patch
/// carries: the directory its tarball is served from.
const REGISTRY_URL: &str = "https://patch.test/patch/npm/in-proc-redirect-pnpm/1.0.0/22222222-2222-4222-8222-222222222222/11111111-1111-4111-8111-111111111111/";

/// The workspace file's two entries for the fixture's patch.
fn registry_entry() -> String {
    format!("  {ALIAS}: {REGISTRY_URL}\n")
}

fn override_entry() -> String {
    format!("  '{NAME}@{VERSION}': '{ALIAS}:{VERSION}'\n")
}

/// The two maps a registry run adds for the fixture's patch.
fn route_maps() -> String {
    format!(
        "namedRegistries:\n{}overrides:\n{}",
        registry_entry(),
        override_entry()
    )
}

/// One dependency of a [`dep_lock`]: its name, version, the registry the
/// lock spells that version through once routed (`1.0.0`, or
/// `socket-11111111:1.0.0`) and its `resolution`.
struct LockedDep<'a> {
    name: &'a str,
    version: &'a str,
    routed: Option<&'a str>,
    resolution: String,
}

impl<'a> LockedDep<'a> {
    fn upstream(name: &'a str, version: &'a str) -> Self {
        LockedDep {
            name,
            version,
            routed: None,
            resolution: format!("{{integrity: {UPSTREAM_SHA512}}}"),
        }
    }

    /// Routed through the registry `alias`, resolving the tarball `url`.
    fn hosted(name: &'a str, version: &'a str, alias: &'a str, url: &str) -> Self {
        LockedDep {
            name,
            version,
            routed: Some(alias),
            resolution: format!("{{integrity: {PATCHED_SHA512}, tarball: {url}}}"),
        }
    }

    fn token(&self) -> String {
        match self.routed {
            Some(alias) => format!("{alias}:{}", self.version),
            None => self.version.to_string(),
        }
    }
}

/// A lockfileVersion 9.0 lock whose `.` importer depends on `deps` (in
/// name order), recording `overrides` (`key: value` lines), as pnpm lays
/// one out.
fn dep_lock(overrides: &[String], deps: &[LockedDep<'_>]) -> String {
    let mut lock = "lockfileVersion: '9.0'\n\n".to_string();
    if !overrides.is_empty() {
        lock.push_str("overrides:\n");
        for entry in overrides {
            lock.push_str(&format!("  {entry}\n"));
        }
        lock.push('\n');
    }
    lock.push_str("importers:\n\n  .:\n    dependencies:\n");
    for dep in deps {
        let spec = dep.token();
        lock.push_str(&format!(
            "      {}:\n        specifier: {spec}\n        version: {}\n",
            dep.name,
            dep.token()
        ));
    }
    lock.push_str("\npackages:\n");
    for dep in deps {
        lock.push_str(&format!(
            "\n  {}@{}:\n    resolution: {}\n",
            dep.name,
            dep.token(),
            dep.resolution
        ));
    }
    lock.push_str("\nsnapshots:\n");
    for dep in deps {
        lock.push_str(&format!("\n  {}@{}: {{}}\n", dep.name, dep.token()));
    }
    lock
}

/// [`mock_reference`] as a patch service that serves registry documents
/// answers it: the grant also carries the patch's registry address.
async fn mock_registry_reference(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": {
                UUID: {
                    "status": "granted",
                    "url": HOSTED_URL,
                    "purl": PURL,
                    "artifacts": [{
                        "kind": "tarball",
                        "url": HOSTED_URL,
                        "integrity": { "sha512": PATCHED_SHA512 }
                    }],
                    "registryOverride": null,
                    "npmRegistryUrl": REGISTRY_URL
                }
            }
        })))
        .mount(server)
        .await;
}

/// [`write_pnpm_project`] pinned to a pnpm the registry route is taken
/// for, its lock laid out as pnpm writes one.
fn write_pinned_pnpm_project(root: &Path) {
    write_pnpm_project(root);
    std::fs::write(
        root.join("package.json"),
        format!(
            r#"{{ "name": "consumer", "version": "0.0.0", "packageManager": "pnpm@12.22.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        dep_lock(&[], &[LockedDep::upstream(NAME, VERSION)]),
    )
    .unwrap();
}

/// The fixture's lock once the scan routed its one dependency.
fn routed_fixture_lock() -> String {
    dep_lock(
        &[format!("{NAME}@{VERSION}: {ALIAS}:{VERSION}")],
        &[LockedDep::hosted(NAME, VERSION, ALIAS, HOSTED_URL)],
    )
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A grant that carries a registry address makes the run route the
/// patched release through the patch's own named registry: a new
/// pnpm-workspace.yaml declares it and overrides the release with it, the
/// lock takes the shape pnpm writes for that, and no `trustLockfile` is
/// written, so pnpm's lockfile verification stays on. The file counts as
/// rewritten, the warning says what it is for, a re-run is byte-stable,
/// and `rollback` takes every byte of it back out: the lock is the
/// pristine one and the file the run created is gone.
#[tokio::test]
#[serial]
async fn hosted_routes_the_patched_package_through_the_patch_servers_registry() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_registry_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pinned_pnpm_project(tmp.path());
    let lock_path = tmp.path().join("pnpm-lock.yaml");
    let pristine = read(&lock_path);

    let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(read(&lock_path), routed_fixture_lock());
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    assert_eq!(
        read(&ws_path),
        format!("packages:\n  - '.'\n{}", route_maps())
    );
    assert!(
        doc["redirect"]["rewrittenFiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "pnpm-workspace.yaml"),
        "{doc}"
    );
    let detail = doc["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["code"] == "redirect_pnpm_trust_lockfile")
        .and_then(|w| w["detail"].as_str())
        .unwrap_or_else(|| panic!("redirect_pnpm_trust_lockfile: {doc}"));
    assert!(
        detail.contains("declares the patch server's registry of each patched package")
            && detail.contains("`socket-<id>:<version>`")
            && detail.contains("commit the file alongside the lock")
            && detail.contains("pnpm clean --lockfile"),
        "{detail}"
    );
    assert!(
        !detail.contains("trustLockfile") && !detail.contains("22222222-2222-4222-8222"),
        "no trust key is written or recommended, and the grant token stays out: {detail}"
    );
    assert_no_ledger(tmp.path());

    let ws = read(&ws_path);
    let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(read(&lock_path), routed_fixture_lock());
    assert_eq!(read(&ws_path), ws);

    let code = rollback_hosted(tmp.path(), &server).await;
    assert_eq!(code, 0, "rollback must restore the pnpm pin");
    assert_eq!(read(&lock_path), pristine);
    assert!(
        !ws_path.exists(),
        "the pnpm-workspace.yaml the run created goes with the pin"
    );
}

/// The registry route is taken only on proof of pnpm 11.20 or newer
/// (older releases write another lock for the same override). A project
/// pinned below that and one with no pnpm pin both get today's
/// `trustLockfile` write; the first is told its pins are why, the second
/// what a pin would change.
#[tokio::test]
#[serial]
async fn hosted_registry_route_needs_a_pnpm_11_20_pin() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_registry_reference(&server).await;

    for (package_manager, hinted) in [(None, true), (Some("pnpm@11.10.0"), false)] {
        let tmp = tempfile::tempdir().unwrap();
        write_pnpm_project(tmp.path());
        if let Some(package_manager) = package_manager {
            std::fs::write(
                tmp.path().join("package.json"),
                format!(
                    r#"{{ "name": "consumer", "version": "0.0.0", "packageManager": "{package_manager}", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#
                ),
            )
            .unwrap();
        }
        let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
        assert_eq!(code, Some(0), "{doc}");
        assert_eq!(
            read(&tmp.path().join("pnpm-workspace.yaml")),
            "packages:\n  - '.'\ntrustLockfile: true\n",
            "{package_manager:?}"
        );
        assert!(
            !read(&tmp.path().join("pnpm-lock.yaml")).contains("@socket-"),
            "{package_manager:?}"
        );
        let texts = warning_texts(&doc);
        assert!(texts.contains("ALL lockfile entries"), "{doc}");
        assert_eq!(
            texts.contains(
                "Pinning pnpm 11.20 or later (for example with package.json `packageManager`) \
                 and re-running the scan switches the project to per-package registry \
                 verification instead of `trustLockfile`"
            ),
            hinted,
            "{package_manager:?}: {doc}"
        );
        assert_eq!(
            texts.contains(
                "Per-package registry verification was not set up because the project's \
                 pnpm pins"
            ) && texts.contains("do not prove pnpm 11.20 or later"),
            !hinted,
            "{package_manager:?}: {doc}"
        );
    }
}

/// A lock that a rules_js hub of the project's Bazel workspace reads is
/// routed where the build of that hub takes a routed lock, and keeps the
/// pin with `trustLockfile` where it may not. The hub here keeps the lock
/// up to date and lists the user's pnpm-workspace.yaml; what differs is
/// the pnpm it runs.
///
/// With the pnpm rules_js picks, a pnpm 10 that reads no registry of the
/// file, the run writes what a patch service that offers no registry
/// gets, and the warning names the call and what kept it off the route.
/// Once the workspace states pnpm 11.28.10 the next run moves the project
/// to the route, and the setting the earlier run wrote goes; a second run
/// changes nothing. Without that tag again the next run leaves the route
/// whole, and with it the one after takes it again. `rollback` gives the
/// user's file and the lock back from either.
#[tokio::test]
#[serial]
async fn hosted_registry_route_under_a_bazel_hub_follows_what_its_build_takes() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_registry_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pinned_pnpm_project(tmp.path());
    let own = "# the project's own\n";
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    std::fs::write(&ws_path, own).unwrap();
    let hub = |pnpm: &str| {
        let module = format!(
            "bazel_dep(name = \"aspect_rules_js\", version = \"3.6.0\")\n\
             npm = use_extension(\"@aspect_rules_js//npm:extensions.bzl\", \"npm\")\n\
             npm.npm_translate_lock(pnpm_lock = \"//:pnpm-lock.yaml\", update_pnpm_lock = True, \
             data = [\"//:pnpm-workspace.yaml\"])\n\
             pnpm = use_extension(\"@aspect_rules_js//npm:extensions.bzl\", \"pnpm\")\n{pnpm}"
        );
        std::fs::write(tmp.path().join("MODULE.bazel"), module).unwrap();
    };
    let eleven = "pnpm.pnpm(name = \"pnpm\", pnpm_version = \"11.28.10\")\n";
    let lock_path = tmp.path().join("pnpm-lock.yaml");
    let pristine = read(&lock_path);
    let trusting = format!("{own}packages:\n  - '.'\ntrustLockfile: true\n");
    let routed = format!("{own}packages:\n  - '.'\n{}", route_maps());
    let scan = || {
        let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
        assert_eq!(code, Some(0), "{doc}");
        (read(&ws_path), read(&lock_path), warning_texts(&doc))
    };

    // The pnpm of the hub is not stated: pinned with `trustLockfile`.
    hub("");
    let (workspace, pinned, texts) = scan();
    assert_eq!(workspace, trusting);
    assert!(
        pinned.contains(HOSTED_URL)
            && !pinned.contains("@socket-")
            && !pinned.contains("overrides:"),
        "{pinned}"
    );
    assert!(
        texts.contains(
            "Per-package registry verification was not set up because a Bazel hub reads the \
             pnpm lock (MODULE.bazel:3), and the pnpm it runs for `update_pnpm_lock` is not \
             stated as 11.20 or later: a lock that a hub reads is routed only where the call \
             of the hub passes nothing but `name`, `pnpm_lock`, `data`, `update_pnpm_lock` and \
             `use_pnpm`, and either leaves `update_pnpm_lock` off, or lists pnpm-workspace.yaml \
             in its `data` and states a pnpm of 11.20 or later"
        ),
        "{texts}"
    );
    let code = rollback_hosted(tmp.path(), &server).await;
    assert_eq!(code, 0, "rollback must restore the pnpm pin");
    assert_eq!(
        (read(&lock_path), read(&ws_path)),
        (pristine.clone(), own.to_string())
    );
    assert_eq!(scan(), (trusting.clone(), pinned.clone(), texts));

    // Stated as 11.28.10: the project moves to the route, and stays.
    hub(eleven);
    for run in ["moves to the route", "changes nothing"] {
        let (workspace, lock, texts) = scan();
        assert_eq!(
            (workspace, lock),
            (routed.clone(), routed_fixture_lock()),
            "{run}"
        );
        assert!(!texts.contains("Bazel"), "{run}: {texts}");
    }

    // The tag goes: the route goes whole, the lock and the file together.
    hub("");
    let (workspace, lock, texts) = scan();
    assert_eq!((workspace, lock), (trusting, pinned.clone()));
    assert!(
        texts.contains("a Bazel hub reads the pnpm lock (MODULE.bazel:3)")
            && texts.contains("An earlier run routed the hosted patches"),
        "{texts}"
    );

    hub(eleven);
    assert_eq!(
        (scan().0, read(&lock_path)),
        (routed, routed_fixture_lock())
    );
    let code = rollback_hosted(tmp.path(), &server).await;
    assert_eq!(code, 0, "rollback must restore the routed pin");
    assert_eq!(read(&lock_path), pristine);
    assert_eq!(read(&ws_path), own);

    // Routed before the hub was there, in a file the run created: under
    // a hub that states a pnpm 10 the route goes and the file, which the
    // hub lists, stays.
    for file in [&ws_path, &tmp.path().join("MODULE.bazel")] {
        std::fs::remove_file(file).unwrap();
    }
    assert_eq!(scan().1, routed_fixture_lock());
    hub("pnpm.pnpm(name = \"pnpm\", pnpm_version = \"10.34.9\")\n");
    let (workspace, lock, _) = scan();
    assert_eq!(workspace, "packages:\n  - '.'\ntrustLockfile: true\n");
    assert_eq!(lock, pinned);
}

/// `--dry-run` with a registry address: nothing lands on disk, the
/// workspace file is reported as would-be-rewritten, and the warning says
/// what the run would declare.
#[tokio::test]
#[serial]
async fn hosted_registry_route_dry_run_writes_nothing() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_registry_reference(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pinned_pnpm_project(tmp.path());
    let lock_before = std::fs::read(tmp.path().join("pnpm-lock.yaml")).unwrap();

    let (code, doc) = run_hosted_json_env(tmp.path(), &server.uri(), &[("SOCKET_DRY_RUN", "1")]);
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(
        std::fs::read(tmp.path().join("pnpm-lock.yaml")).unwrap(),
        lock_before
    );
    assert!(!tmp.path().join("pnpm-workspace.yaml").exists());
    let rewritten = doc["redirect"]["rewrittenFiles"].as_array().unwrap();
    for file in ["pnpm-lock.yaml", "pnpm-workspace.yaml"] {
        assert!(rewritten.iter().any(|f| f == file), "{file}: {doc}");
    }
    assert!(
        warning_texts(&doc)
            .contains("a new pnpm-workspace.yaml would declare the patch server's registry"),
        "{doc}"
    );
}

/// In a workspace file the user wrote, the two entries are added and
/// every other byte kept: the user's own registries and overrides, their
/// comments, their line endings, and registries of their own under
/// `socket` and under the very name ours would take (ours then takes four
/// more digits). The lock's record of the overrides
/// keeps the user's entry beside ours. `rollback` takes exactly ours back
/// out of both files (no `pnpm_trust_lockfile_left` guesswork, unlike the
/// trust key).
#[tokio::test]
#[serial]
async fn hosted_registry_route_merges_into_a_users_workspace_yaml_and_rolls_back() {
    let server = MockServer::start().await;
    mock_discovery(&server).await;
    mock_registry_reference(&server).await;
    mock_registry_version(&server, NAME, VERSION).await;

    let ours = route_maps();
    for (user_ws, want) in [
        (
            "# team workspace\npackages:\n  - '.'\n  - 'tools/*'\n\ncatalog:\n  react: ^18.0.0\n",
            format!(
                "# team workspace\npackages:\n  - '.'\n  - 'tools/*'\n\ncatalog:\n  react: ^18.0.0\n{ours}"
            ),
        ),
        (
            "packages:\r\n  - '.'\r\n  - 'tools/*'\r\n",
            format!("packages:\n  - '.'\n  - 'tools/*'\n{ours}").replace('\n', "\r\n"),
        ),
        (
            "packages:\n  - '.'\n  - 'tools/*'\nnamedRegistries:\n  corp: https://npm.corp.example/\noverrides:\n  lodash: ^4.17.21 # pinned\ntrustLockfile: false\n",
            format!(
                "packages:\n  - '.'\n  - 'tools/*'\nnamedRegistries:\n  corp: https://npm.corp.example/\n{}overrides:\n  lodash: ^4.17.21 # pinned\n{}trustLockfile: false\n",
                registry_entry(),
                override_entry()
            ),
        ),
        (
            "packages:\n  - '.'\nnamedRegistries:\n  socket: https://npm.corp.example/\n  socket-11111111: https://npm.work.example/\n",
            format!(
                "packages:\n  - '.'\nnamedRegistries:\n  socket: https://npm.corp.example/\n  socket-11111111: https://npm.work.example/\n  socket-111111111111: {REGISTRY_URL}\noverrides:\n  '{NAME}@{VERSION}': 'socket-111111111111:{VERSION}'\n"
            ),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pinned_pnpm_project(tmp.path());
        let ws_path = tmp.path().join("pnpm-workspace.yaml");
        std::fs::write(&ws_path, user_ws).unwrap();
        // The lock records the overrides the user's file sets.
        let users_override = user_ws.contains("lodash");
        let recorded: Vec<String> = users_override
            .then(|| "lodash: ^4.17.21".to_string())
            .into_iter()
            .collect();
        let lock_path = tmp.path().join("pnpm-lock.yaml");
        let pristine = dep_lock(&recorded, &[LockedDep::upstream(NAME, VERSION)]);
        std::fs::write(&lock_path, &pristine).unwrap();

        let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
        assert_eq!(code, Some(0), "{doc}");
        assert_eq!(read(&ws_path), want, "{user_ws:?}");
        let alias = if user_ws.contains("  socket-11111111: ") {
            "socket-111111111111"
        } else {
            ALIAS
        };
        let mut routed_overrides = recorded.clone();
        routed_overrides.push(format!("{NAME}@{VERSION}: {alias}:{VERSION}"));
        assert_eq!(
            read(&lock_path),
            dep_lock(
                &routed_overrides,
                &[LockedDep::hosted(NAME, VERSION, alias, HOSTED_URL)]
            ),
            "{user_ws:?}"
        );

        let (code, warnings, envelope) = rollback_subprocess(tmp.path(), &server, &[]);
        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            read(&ws_path),
            user_ws,
            "rollback restores the user's file byte for byte"
        );
        assert_eq!(
            read(&lock_path),
            pristine,
            "rollback restores the lock, the user's override still recorded: {user_ws:?}"
        );
        assert!(
            !warnings.contains(&"pnpm_trust_lockfile_left".to_string()),
            "{envelope}"
        );
    }
}

/// A project an earlier run configured with `trustLockfile: true` (a patch
/// service that gave no registry address then) moves to the registry route
/// on the run that has an address for every pin: the trust key that run
/// wrote goes, so pnpm verifies the whole lockfile again. And the reverse:
/// the next run whose grant has no address puts the project back on
/// trust, with nothing of the route left in either file.
#[tokio::test]
#[serial]
async fn hosted_registry_route_replaces_the_trust_key_and_goes_back_cleanly() {
    let before = MockServer::start().await;
    mock_discovery(&before).await;
    mock_reference(&before).await;
    let after = MockServer::start().await;
    mock_discovery(&after).await;
    mock_registry_reference(&after).await;

    let tmp = tempfile::tempdir().unwrap();
    write_pinned_pnpm_project(tmp.path());
    let ws_path = tmp.path().join("pnpm-workspace.yaml");
    let lock_path = tmp.path().join("pnpm-lock.yaml");
    const TRUST: &str = "packages:\n  - '.'\ntrustLockfile: true\n";

    let (code, doc) = run_hosted_json(tmp.path(), &before.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(
        read(&ws_path),
        TRUST,
        "a grant without a registry address keeps today's trust write"
    );
    let trust_lock = read(&lock_path);
    assert!(
        trust_lock.contains(&format!("tarball: {HOSTED_URL}")) && !trust_lock.contains("@socket-"),
        "{trust_lock}"
    );
    assert!(
        !warning_texts(&doc).contains("registry verification"),
        "a patch service that offers no route says nothing of one: {doc}"
    );

    let (code, doc) = run_hosted_json(tmp.path(), &after.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(
        read(&ws_path),
        format!("packages:\n  - '.'\n{}", route_maps())
    );
    assert_eq!(read(&lock_path), routed_fixture_lock());
    assert!(
        warning_texts(&doc).contains("an earlier socket-patch run wrote there was removed"),
        "{doc}"
    );

    // The grant lost its address: a dry run says what would go and writes
    // nothing; the wet run puts the project back on trust whole.
    let (code, doc) = run_hosted_json_env(tmp.path(), &before.uri(), &[("SOCKET_DRY_RUN", "1")]);
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(read(&lock_path), routed_fixture_lock());
    assert_eq!(
        read(&ws_path),
        format!("packages:\n  - '.'\n{}", route_maps())
    );
    let rewritten = doc["redirect"]["rewrittenFiles"].as_array().unwrap();
    for file in ["pnpm-lock.yaml", "pnpm-workspace.yaml"] {
        assert!(rewritten.iter().any(|f| f == file), "{file}: {doc}");
    }
    let texts = warning_texts(&doc);
    assert!(
        texts.contains("those entries would be removed")
            && texts.contains(&format!(
                "the patch service gave no registry address for {NAME}@{VERSION}"
            )),
        "{doc}"
    );
    let (code, doc) = run_hosted_json(tmp.path(), &before.uri());
    assert_eq!(code, Some(0), "{doc}");
    assert_eq!(read(&ws_path), TRUST);
    assert_eq!(read(&lock_path), trust_lock);
    assert!(
        warning_texts(&doc).contains("those entries were removed"),
        "{doc}"
    );

    // `--no-trust-lockfile-config` opts out of the registry write as well:
    // the run is the trust run that writes no file.
    let fresh = tempfile::tempdir().unwrap();
    write_pinned_pnpm_project(fresh.path());
    let (code, doc) = run_hosted_json_env(
        fresh.path(),
        &after.uri(),
        &[("SOCKET_NO_TRUST_LOCKFILE_CONFIG", "1")],
    );
    assert_eq!(code, Some(0), "{doc}");
    assert!(
        !fresh.path().join("pnpm-workspace.yaml").exists(),
        "the opt-out writes no workspace file"
    );
    assert!(
        !read(&fresh.path().join("pnpm-lock.yaml")).contains("@socket-"),
        "and the lock stays in the plain shape"
    );
    assert!(
        warning_texts(&doc).contains("pnpm install --trust-lockfile"),
        "{doc}"
    );
}

/// [`rollback_subprocess`] for `remove <purl>` or `rollback [<purl>…]`.
fn unwind_subprocess(
    cwd: &Path,
    server: &MockServer,
    command: &str,
    targets: &[&str],
) -> (i32, serde_json::Value) {
    let out = hermetic::binary_command()
        .env_remove("npm_config_registry")
        .env_remove("NPM_CONFIG_REGISTRY")
        .env(
            "SOCKET_NPM_REGISTRY",
            format!("{}/npm-registry", server.uri()),
        )
        .arg(command)
        .args(targets)
        .args([
            "--json",
            "--yes",
            "--patch-server-url",
            "https://patch.test",
            "--cwd",
            cwd.to_str().unwrap(),
        ])
        .output()
        .expect("run socket-patch");
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{command} --json stdout must be a JSON envelope: {e}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), envelope)
}

/// `rollback` and `remove` take one package out of the route and leave
/// the other routed: its lock key back to the plain one with the upstream
/// resolution, the importer's specifier back to what package.json asks
/// for, its registry and its override gone from the workspace file and
/// from the lock's record at once. The other package's registry and
/// override are not touched. The rest of the rollback then removes the
/// file the route created and the lock's `overrides:` block.
#[tokio::test]
#[serial]
async fn rollback_and_remove_take_one_package_out_of_the_route() {
    const OTHER: &str = "other-pkg";
    const OTHER_VERSION: &str = "2.0.0";
    const OTHER_PURL: &str = "pkg:npm/other-pkg@2.0.0";
    const OTHER_ALIAS: &str = "socket-33333333";
    let other_url = "https://patch.test/patch/npm/other-pkg/2.0.0/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/other-pkg-2.0.0.tgz";
    let server = MockServer::start().await;
    mock_registry_version(&server, NAME, VERSION).await;
    mock_registry_version(&server, OTHER, OTHER_VERSION).await;

    let other_registry = format!(
        "  {OTHER_ALIAS}: {}\n",
        other_url.trim_end_matches("other-pkg-2.0.0.tgz")
    );
    let other_override = format!("  '{OTHER}@{OTHER_VERSION}': '{OTHER_ALIAS}:{OTHER_VERSION}'\n");
    for command in ["rollback", "remove"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(
            root.join("package.json"),
            format!(
                r#"{{ "name": "root", "version": "1.0.0", "dependencies": {{ "{NAME}": "{VERSION}", "{OTHER}": "{OTHER_VERSION}" }} }}"#
            ),
        )
        .unwrap();
        let ws_path = root.join("pnpm-workspace.yaml");
        std::fs::write(
            &ws_path,
            format!(
                "packages:\n  - '.'\nnamedRegistries:\n{}{other_registry}overrides:\n{}{other_override}",
                registry_entry(),
                override_entry()
            ),
        )
        .unwrap();
        let lock_path = root.join("pnpm-lock.yaml");
        std::fs::write(
            &lock_path,
            dep_lock(
                &[
                    format!("{NAME}@{VERSION}: {ALIAS}:{VERSION}"),
                    format!("{OTHER}@{OTHER_VERSION}: {OTHER_ALIAS}:{OTHER_VERSION}"),
                ],
                &[
                    LockedDep::hosted(NAME, VERSION, ALIAS, HOSTED_URL),
                    LockedDep::hosted(OTHER, OTHER_VERSION, OTHER_ALIAS, other_url),
                ],
            ),
        )
        .unwrap();

        let (code, envelope) = unwind_subprocess(root, &server, command, &[PURL]);
        assert_eq!(code, 0, "{command}: {envelope}");
        assert_eq!(
            read(&lock_path),
            dep_lock(
                &[format!(
                    "{OTHER}@{OTHER_VERSION}: {OTHER_ALIAS}:{OTHER_VERSION}"
                )],
                &[
                    LockedDep::upstream(NAME, VERSION),
                    LockedDep::hosted(OTHER, OTHER_VERSION, OTHER_ALIAS, other_url),
                ],
            ),
            "{command}: one release back on the registry, the other routed"
        );
        assert_eq!(
            read(&ws_path),
            format!(
                "packages:\n  - '.'\nnamedRegistries:\n{other_registry}overrides:\n{other_override}"
            ),
            "{command}: the restored release's registry and override go from the file with it"
        );

        // The rest: the lock is the pristine one, and the file the route
        // created is gone.
        let (code, envelope) = unwind_subprocess(root, &server, command, &[OTHER_PURL]);
        assert_eq!(code, 0, "{command}: {envelope}");
        assert_eq!(
            read(&lock_path),
            dep_lock(
                &[],
                &[
                    LockedDep::upstream(NAME, VERSION),
                    LockedDep::upstream(OTHER, OTHER_VERSION),
                ],
            ),
            "{command}"
        );
        assert!(!ws_path.exists(), "{command}: {envelope}");
    }
}

/// The route goes one package at a time across a workspace's locks: a
/// scoped rollback that restores the root pin while a member's own lock
/// keeps its hosted pin removes the root pin's registry and override from
/// the file, and the override from EVERY lock's record of it (pnpm
/// compares each lock's record with the file), and leaves the member's
/// routed.
#[tokio::test]
#[serial]
async fn rollback_removes_only_the_route_of_restored_pins() {
    const OTHER: &str = "other-pkg";
    const OTHER_VERSION: &str = "2.0.0";
    const OTHER_ALIAS: &str = "socket-33333333";
    let other_url = "https://patch.test/patch/npm/other-pkg/2.0.0/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/other-pkg-2.0.0.tgz";
    let server = MockServer::start().await;
    mock_registry_version(&server, NAME, VERSION).await;
    mock_registry_version(&server, OTHER, OTHER_VERSION).await;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        format!(r#"{{ "name": "root", "version": "1.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#),
    )
    .unwrap();
    let user_ws = "packages:\n  - packages/*\nsharedWorkspaceLockfile: false\n";
    let other_registry = format!(
        "  {OTHER_ALIAS}: {}\n",
        other_url.trim_end_matches("other-pkg-2.0.0.tgz")
    );
    let other_override = format!("  '{OTHER}@{OTHER_VERSION}': '{OTHER_ALIAS}:{OTHER_VERSION}'\n");
    std::fs::write(
        root.join("pnpm-workspace.yaml"),
        format!(
            "{user_ws}namedRegistries:\n{}{other_registry}overrides:\n{}{other_override}",
            registry_entry(),
            override_entry()
        ),
    )
    .unwrap();
    let both = [
        format!("{NAME}@{VERSION}: {ALIAS}:{VERSION}"),
        format!("{OTHER}@{OTHER_VERSION}: {OTHER_ALIAS}:{OTHER_VERSION}"),
    ];
    std::fs::write(
        root.join("pnpm-lock.yaml"),
        dep_lock(
            &both,
            &[LockedDep::hosted(NAME, VERSION, ALIAS, HOSTED_URL)],
        ),
    )
    .unwrap();
    let member = root.join("packages/a");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::write(
        member.join("package.json"),
        format!(r#"{{ "name": "a", "version": "1.0.0", "dependencies": {{ "{OTHER}": "{OTHER_VERSION}" }} }}"#),
    )
    .unwrap();
    std::fs::write(
        member.join("pnpm-lock.yaml"),
        dep_lock(
            &both,
            &[LockedDep::hosted(
                OTHER,
                OTHER_VERSION,
                OTHER_ALIAS,
                other_url,
            )],
        ),
    )
    .unwrap();

    let (code, _, envelope) = rollback_subprocess(root, &server, &[PURL]);
    assert_eq!(code, 0, "{envelope}");
    assert_eq!(
        read(&root.join("pnpm-lock.yaml")),
        dep_lock(&both[1..], &[LockedDep::upstream(NAME, VERSION)]),
        "the root pin is restored, and its lock records the override that is left"
    );
    assert_eq!(
        read(&member.join("pnpm-lock.yaml")),
        dep_lock(
            &both[1..],
            &[LockedDep::hosted(
                OTHER,
                OTHER_VERSION,
                OTHER_ALIAS,
                other_url
            )]
        ),
        "the out-of-scope member pin stays routed, its record following the file"
    );
    assert_eq!(
        read(&root.join("pnpm-workspace.yaml")),
        format!("{user_ws}namedRegistries:\n{other_registry}overrides:\n{other_override}"),
        "only the restored pin's registry and override go"
    );

    // The rest of the rollback takes the route out, and the user's file is
    // back byte for byte.
    let (code, _, envelope) = rollback_subprocess(root, &server, &[]);
    assert_eq!(code, 0, "{envelope}");
    assert_eq!(read(&root.join("pnpm-workspace.yaml")), user_ws);
    assert_eq!(
        read(&root.join("pnpm-lock.yaml")),
        dep_lock(&[], &[LockedDep::upstream(NAME, VERSION)])
    );
    assert_eq!(
        read(&member.join("pnpm-lock.yaml")),
        dep_lock(&[], &[LockedDep::upstream(OTHER, OTHER_VERSION)])
    );
}

/// A rollback never leaves a route half undone. Restoring a routed pin
/// takes its override and its registry out of the workspace file, and
/// that file serves every lock of the workspace. When the rollback cannot
/// account for all of them, it must not restore the pin and then leave,
/// or strip, what another lock still installs through: the pin is refused
/// and stays hosted, with not a byte of any file changed.
///
/// Two ways it cannot account for them: a member's own lock that the
/// route's edits cannot read (mixed line endings) and that still names a
/// registry; and a workspace whose members cannot be listed at all
/// (`sharedWorkspaceLockfile: false` with no `packages:`).
#[tokio::test]
#[serial]
async fn rollback_refuses_a_routed_pin_whose_route_it_cannot_settle() {
    const OTHER: &str = "other-pkg";
    const OTHER_VERSION: &str = "2.0.0";
    const OTHER_ALIAS: &str = "socket-33333333";
    let other_url = "https://patch.test/patch/npm/other-pkg/2.0.0/22222222-2222-4222-8222-222222222222/33333333-3333-4333-8333-333333333333/other-pkg-2.0.0.tgz";
    let server = MockServer::start().await;
    mock_registry_version(&server, NAME, VERSION).await;
    mock_registry_version(&server, OTHER, OTHER_VERSION).await;
    let other_registry = format!(
        "  {OTHER_ALIAS}: {}\n",
        other_url.trim_end_matches("other-pkg-2.0.0.tgz")
    );
    let other_override = format!("  '{OTHER}@{OTHER_VERSION}': '{OTHER_ALIAS}:{OTHER_VERSION}'\n");
    let both = [
        format!("{NAME}@{VERSION}: {ALIAS}:{VERSION}"),
        format!("{OTHER}@{OTHER_VERSION}: {OTHER_ALIAS}:{OTHER_VERSION}"),
    ];
    let root_lock = dep_lock(
        &both,
        &[LockedDep::hosted(NAME, VERSION, ALIAS, HOSTED_URL)],
    );
    let member_lock = dep_lock(
        &both,
        &[LockedDep::hosted(
            OTHER,
            OTHER_VERSION,
            OTHER_ALIAS,
            other_url,
        )],
    );
    for (case, settings, member_lock, why) in [
        (
            "a member lock that cannot be read",
            "packages:\n  - packages/*\nsharedWorkspaceLockfile: false\n",
            member_lock.replacen('\n', "\r\n", 1),
            "mixes CRLF and LF line endings",
        ),
        (
            "members that cannot be listed",
            "sharedWorkspaceLockfile: false\n",
            member_lock.clone(),
            "no `packages:` list",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(
            root.join("package.json"),
            format!(r#"{{ "name": "root", "version": "1.0.0", "dependencies": {{ "{NAME}": "{VERSION}" }} }}"#),
        )
        .unwrap();
        let workspace = format!(
            "{settings}namedRegistries:\n{}{other_registry}overrides:\n{}{other_override}",
            registry_entry(),
            override_entry()
        );
        std::fs::write(root.join("pnpm-workspace.yaml"), &workspace).unwrap();
        std::fs::write(root.join("pnpm-lock.yaml"), &root_lock).unwrap();
        let member = root.join("packages/a");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("package.json"),
            format!(r#"{{ "name": "a", "version": "1.0.0", "dependencies": {{ "{OTHER}": "{OTHER_VERSION}" }} }}"#),
        )
        .unwrap();
        std::fs::write(member.join("pnpm-lock.yaml"), &member_lock).unwrap();

        let (code, _, envelope) = rollback_subprocess(root, &server, &[PURL]);
        assert_eq!(
            read(&root.join("pnpm-workspace.yaml")),
            workspace,
            "{case}: the workspace file keeps the whole route: {envelope}"
        );
        assert_eq!(
            read(&root.join("pnpm-lock.yaml")),
            root_lock,
            "{case}: the pin stays hosted: {envelope}"
        );
        assert_eq!(read(&member.join("pnpm-lock.yaml")), member_lock, "{case}");
        assert_ne!(code, 0, "{case}: the refusal fails the run: {envelope}");
        assert!(
            envelope.to_string().contains(why),
            "{case}: the refusal says why: {envelope}"
        );
    }
}

/// A package that left the lock (removed, or upgraded to a release with no
/// patch) takes what is left of its route with it on the next scan, even
/// one the patch service offers nothing to: its override leaves the
/// workspace file and the lock's record together, and the registry with
/// it. The file a routed scan created goes with them; a file of the
/// user's is back to their bytes. A dry run reports the files and writes
/// nothing. No `trustLockfile` and no pnpm warning take their place:
/// nothing in the lock is hosted.
/// (The fixture's patch server is named to the run: with no grant left to
/// vouch for it, a registry on an origin the run does not know for a patch
/// server is the user's.)
#[tokio::test]
#[serial]
async fn hosted_scan_with_no_patch_left_takes_the_route_out() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [],
            "canAccessPaidPatches": false,
        })))
        .mount(&server)
        .await;

    const UPGRADED: &str = "1.0.1";
    let stale = format!("{NAME}@{VERSION}: {ALIAS}:{VERSION}");
    for (user_ws, left) in [
        // The file a routed scan created is deleted with the last of the
        // route, not left as a bare `packages` list.
        (None, None),
        (
            Some("packages:\n  - 'apps/*'\noverrides:\n  lodash: ^4.17.21\n"),
            Some("packages:\n  - 'apps/*'\noverrides:\n  lodash: ^4.17.21\n".to_string()),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        write_pinned_pnpm_project(tmp.path());
        let ws_path = tmp.path().join("pnpm-workspace.yaml");
        let lock_path = tmp.path().join("pnpm-lock.yaml");
        let routed_ws = match user_ws {
            None => format!("packages:\n  - '.'\n{}", route_maps()),
            Some(user) => format!(
                "{user}{}namedRegistries:\n{}",
                override_entry(),
                registry_entry()
            ),
        };
        std::fs::write(&ws_path, &routed_ws).unwrap();
        // The lock after the user's upgrade: the release is gone, the
        // override pnpm was configured with is still recorded.
        let recorded: Vec<String> = user_ws
            .map(|_| "lodash: ^4.17.21".to_string())
            .into_iter()
            .collect();
        let mut with_stale = recorded.clone();
        with_stale.push(stale.clone());
        let upgraded = [LockedDep::upstream(NAME, UPGRADED)];
        let lock_before = dep_lock(&with_stale, &upgraded);
        std::fs::write(&lock_path, &lock_before).unwrap();

        const PATCH_SERVER: (&str, &str) = ("SOCKET_PATCH_SERVER_URL", "https://patch.test");
        // On an origin the run does not know for a patch server the
        // registry is not the CLI's to remove.
        let (code, doc) = run_hosted_json(tmp.path(), &server.uri());
        assert_eq!(code, Some(0), "{doc}");
        assert_eq!(read(&lock_path), lock_before, "{doc}");
        assert_eq!(read(&ws_path), routed_ws, "{doc}");

        let (code, doc) = run_hosted_json_env(
            tmp.path(),
            &server.uri(),
            &[PATCH_SERVER, ("SOCKET_DRY_RUN", "1")],
        );
        assert_eq!(code, Some(0), "{doc}");
        assert_eq!(read(&lock_path), lock_before, "a dry run writes nothing");
        assert_eq!(read(&ws_path), routed_ws, "a dry run writes nothing");
        let rewritten = doc["redirect"]["rewrittenFiles"].as_array().unwrap();
        for file in ["pnpm-lock.yaml", "pnpm-workspace.yaml"] {
            assert!(rewritten.iter().any(|f| f == file), "{file}: {doc}");
        }

        let (code, doc) = run_hosted_json_env(tmp.path(), &server.uri(), &[PATCH_SERVER]);
        assert_eq!(code, Some(0), "{doc}");
        assert_eq!(
            std::fs::read_to_string(&ws_path).ok(),
            left,
            "{user_ws:?}: {doc}"
        );
        assert_eq!(
            read(&lock_path),
            dep_lock(&recorded, &upgraded),
            "{user_ws:?}"
        );
        assert!(
            !warning_texts(&doc).contains("trustLockfile"),
            "nothing is hosted, so nothing is said of trust: {doc}"
        );
        // Nothing is left to tidy.
        let (code, doc) = run_hosted_json_env(tmp.path(), &server.uri(), &[PATCH_SERVER]);
        assert_eq!(code, Some(0), "{doc}");
        assert_eq!(std::fs::read_to_string(&ws_path).ok(), left);
        assert!(
            doc["redirect"]["rewrittenFiles"]
                .as_array()
                .is_none_or(|files| files.is_empty()),
            "{doc}"
        );
    }
}
