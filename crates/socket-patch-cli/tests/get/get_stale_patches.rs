//! `get` over a project whose manifest holds a stale patch: a record for
//! a version of a package the project no longer uses.
//!
//! `get` runs `apply` over the whole manifest after it saves its patch.
//! A stale record beside the patch it fetched is named once, with the
//! command that removes it, and never fails the run. A patch fetched for
//! a version the project has moved off is stale as soon as it is saved:
//! `get` saves it, says so, and exits 0, where it used to fail the apply.

use wiremock::MockServer;

use crate::common::parse_json_envelope;
use crate::get_fixture::{
    install_npm_fixture, manifest_json, mount_real_view, run_get_bin, write_project, AFTER_BYTES,
    NAME, PURL, UUID,
};

const STALE: &str = "pkg:npm/widget@1.0.0";
const STALE_UUID: &str = "57a1e000-0000-4000-8000-000000000002";

/// Add a `widget@1.0.0` record to the manifest of a project that has
/// `widget@2.0.0` installed.
fn add_stale_record(root: &std::path::Path) {
    install_npm_fixture(root, "widget", "2.0.0");
    crate::get_fixture::seed_manifest_with(root, STALE, STALE_UUID);
}

fn stale_warnings(v: &serde_json::Value) -> Vec<String> {
    v["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["code"] == "patch_stale")
        .filter_map(|w| w["detail"].as_str().map(str::to_string))
        .collect()
}

const NOTICE: &str =
    "Warning: 1 manifest patch is stale (the project uses another version of the package; \
     skipped):";
const REMEDY: &str = "Run `socket-patch scan --prune` to remove it from the manifest.";

/// A stale record beside the patch `get` fetched: the fetched patch is
/// applied, the stale one is named once with the remedy, and the run
/// succeeds. `--json` carries it as one `patch_stale` warning.
#[tokio::test]
async fn a_stale_record_beside_the_fetched_patch_is_named_once() {
    let server = MockServer::start().await;
    mount_real_view(&server, UUID, PURL).await;

    let tmp = tempfile::tempdir().unwrap();
    write_project(tmp.path());
    add_stale_record(tmp.path());
    let (code, stdout, stderr) = run_get_bin(tmp.path(), &server.uri(), &[UUID]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(stderr.matches(NOTICE).count(), 1, "{stderr}");
    assert!(
        stderr.contains("  - pkg:npm/widget@1.0.0 (2.0.0 is installed)") && stderr.contains(REMEDY),
        "{stderr}"
    );
    assert!(
        stdout.contains("Applied 1 of 2 patches: 1 stale."),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("node_modules").join(NAME).join("index.js")).unwrap(),
        AFTER_BYTES
    );
    assert!(manifest_json(tmp.path())["patches"][STALE].is_object());

    let tmp = tempfile::tempdir().unwrap();
    write_project(tmp.path());
    add_stale_record(tmp.path());
    let (code, stdout, stderr) = run_get_bin(tmp.path(), &server.uri(), &[UUID, "--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    assert_eq!(v["summary"]["applied"], 1, "{v}");
    assert_eq!(
        stale_warnings(&v),
        [
            "pkg:npm/widget@1.0.0: The patch is for 1.0.0, but 2.0.0 is installed (stale \
             patch); run `socket-patch scan --prune` to remove it from the manifest"
        ],
        "{v}"
    );
    assert!(!stderr.contains("stale"), "{stderr}");
}

/// The patch `get` fetched is for a version the project moved off. It is
/// saved, skipped as stale and named once: one `skipped` event in
/// `--json` and no second mention as a warning. The run exits 0, as
/// `apply` does on the same manifest.
#[tokio::test]
async fn a_fetched_patch_for_a_version_the_project_moved_off_is_a_stale_skip() {
    let server = MockServer::start().await;
    mount_real_view(&server, UUID, PURL).await;
    let moved_project = || {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{ "name": "consumer", "version": "0.0.0" }"#,
        )
        .unwrap();
        install_npm_fixture(tmp.path(), NAME, "2.0.0");
        tmp
    };

    let tmp = moved_project();
    let (code, stdout, stderr) = run_get_bin(tmp.path(), &server.uri(), &[UUID]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(stderr.matches(NOTICE).count(), 1, "{stderr}");
    assert!(
        stderr.contains("  - pkg:npm/covgap-pkg@1.0.0 (2.0.0 is installed)")
            && stderr.contains(REMEDY),
        "{stderr}"
    );
    assert!(
        stdout.contains("Applied 0 of 1 patch: 1 stale."),
        "{stdout}"
    );

    let tmp = moved_project();
    let (code, stdout, stderr) = run_get_bin(tmp.path(), &server.uri(), &[UUID, "--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    let stale: Vec<&serde_json::Value> = v["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["errorCode"] == "patch_stale")
        .collect();
    assert_eq!(stale.len(), 1, "{v}");
    assert_eq!(stale[0]["action"], "skipped", "{v}");
    assert_eq!(stale[0]["purl"], PURL, "{v}");
    assert_eq!(stale[0]["uuid"], UUID, "{v}");
    assert_eq!(v["summary"]["applied"], 0, "{v}");
    assert_eq!(v["summary"]["failed"], 0, "{v}");
    assert!(
        stale_warnings(&v).is_empty(),
        "the event already says it; {v}"
    );
}
