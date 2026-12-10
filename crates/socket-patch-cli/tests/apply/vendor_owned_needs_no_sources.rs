//! A vendor-owned record needs none of its patch files.
//!
//! `apply` skips a package `socket-patch vendor` owns: the committed
//! artifact is the patch, and a vendored project commits no
//! `.socket/blobs/`. A project vendored from a manifest (an older vendored
//! layout, or `vendor` after an agent-mode `get`) still has the record in
//! `.socket/manifest.json`, though, and `apply` staged that record's files
//! before it skipped it: `--offline` failed with `offline_missing_sources`
//! and a remedy (`repair`) that downloads nothing for a vendored record,
//! and every other run asked the server for them.

use std::path::{Path, PathBuf};

use crate::apply_fixture::{
    install_npm_pkg, one_file, patch_record, run_apply, write_manifest, write_root_package_json,
    MM_AFTER, MM_BEFORE,
};
use crate::common::envelope::{event_for, parse_json_envelope, warning_codes};
use crate::common::git_sha256;

const VENDORED_PURL: &str = "pkg:npm/left-pad@1.3.0";
const VENDORED_UUID: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const VENDORED_AFTER: &[u8] = b"module.exports = 'the vendored patch';\n";
const OTHER_PURL: &str = "pkg:npm/widget@1.0.0";
const OTHER_UUID: &str = "cccccccc-0000-4000-8000-000000000003";

/// A project with a record for `left-pad`, which the vendor ledger owns at
/// the record's patch, and (`with_other`) one for `widget`, which nothing
/// owns. No patch file of either is under `.socket/`. Returns widget's
/// installed `index.js`.
fn project(root: &Path, with_other: bool) -> PathBuf {
    write_root_package_json(root);
    let mut patches = serde_json::Map::new();
    patches.insert(
        VENDORED_PURL.to_string(),
        patch_record(
            VENDORED_UUID,
            one_file("package/index.js", MM_BEFORE, VENDORED_AFTER),
        ),
    );
    if with_other {
        patches.insert(
            OTHER_PURL.to_string(),
            patch_record(
                OTHER_UUID,
                one_file("package/index.js", MM_BEFORE, MM_AFTER),
            ),
        );
    }
    write_manifest(root, serde_json::Value::Object(patches));
    let vendor_dir = root.join(".socket/vendor");
    std::fs::create_dir_all(vendor_dir.join("npm").join(VENDORED_UUID)).unwrap();
    std::fs::write(
        vendor_dir.join("state.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "entries": {
                VENDORED_PURL: {
                    "ecosystem": "npm",
                    "basePurl": VENDORED_PURL,
                    "uuid": VENDORED_UUID,
                    "artifact": {
                        "path": format!(".socket/vendor/npm/{VENDORED_UUID}/left-pad-1.3.0.tgz"),
                    },
                    "wiring": [],
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    install_npm_pkg(root, "left-pad", "1.3.0", Some(VENDORED_AFTER));
    install_npm_pkg(root, "widget", "1.0.0", Some(MM_BEFORE))
}

/// Offline, with no patch file on disk: the vendored record is the skip it
/// always was, and the run no longer fails for files it never reads.
#[test]
fn an_offline_apply_of_a_vendored_project_needs_no_patch_files() {
    let tmp = tempfile::tempdir().unwrap();
    project(tmp.path(), false);
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "success", "{env:#}");
    let event = event_for(&env, VENDORED_PURL);
    assert_eq!(event["action"], "skipped", "{env:#}");
    assert_eq!(event["errorCode"], "vendored", "{env:#}");
    assert!(
        !warning_codes(&env).contains(&"offline_missing_sources".to_string()),
        "{env:#}"
    );

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--silent"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.is_empty(), "{stderr}");
}

/// A record the run does apply still needs its files: offline, the one
/// beside the vendored record fails the run, and names itself alone.
#[test]
fn a_record_applied_in_place_beside_it_still_needs_its_files() {
    let tmp = tempfile::tempdir().unwrap();
    project(tmp.path(), true);
    let (code, _, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("1 patch has no local source and --offline is set")
            && stderr.contains(OTHER_PURL)
            && !stderr.contains(VENDORED_PURL),
        "{stderr}"
    );
}

/// Online, the server is asked for the other record's file and for none of
/// the vendored record's.
#[tokio::test]
async fn an_online_apply_asks_for_no_file_of_a_vendored_record() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let tmp = tempfile::tempdir().unwrap();
    let widget = project(tmp.path(), true);
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(MM_AFTER.to_vec()))
        .mount(&mock)
        .await;
    let uri = mock.uri();
    let root = tmp.path().to_path_buf();
    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_apply(
            &root,
            &["--json"],
            &[
                ("SOCKET_API_URL", uri.as_str()),
                ("SOCKET_API_TOKEN", "fake-token-for-test"),
                ("SOCKET_ORG_SLUG", "test-org"),
            ],
        )
    })
    .await
    .unwrap();
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(
        event_for(&env, VENDORED_PURL)["errorCode"],
        "vendored",
        "{env:#}"
    );
    assert_eq!(event_for(&env, OTHER_PURL)["action"], "applied", "{env:#}");
    assert_eq!(std::fs::read(&widget).unwrap(), MM_AFTER);
    let blob_requests: Vec<String> = mock
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.path().to_string())
        .filter(|path| path.contains("/patches/blob/"))
        .collect();
    assert_eq!(
        blob_requests,
        [format!(
            "/v0/orgs/test-org/patches/blob/{}",
            git_sha256(MM_AFTER)
        )],
        "no file of the vendored record is asked for"
    );
}

/// Staging goes by the ledger, so a ledger that cannot be read is said
/// beside the staging failure it may have caused: every record then reads
/// as applied in place and wants its files.
#[test]
fn an_unreadable_ledger_is_named_beside_the_missing_files() {
    let tmp = tempfile::tempdir().unwrap();
    project(tmp.path(), false);
    std::fs::write(tmp.path().join(".socket/vendor/state.json"), "{ not json").unwrap();
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    let codes = warning_codes(&env);
    assert!(
        codes.contains(&"vendor_state_unreadable".to_string()),
        "{env:#}"
    );
}
