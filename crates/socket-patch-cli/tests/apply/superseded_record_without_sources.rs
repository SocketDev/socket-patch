//! A record a hosted patch superseded does not stop a run for want of its
//! patch files.
//!
//! `apply` stages every record's patch files before it looks at a
//! package, and a run that cannot get one of them stops there
//! (`offline_missing_sources`, `sources_download_failed`). For a record
//! the lockfile's hosted patch superseded that was the common case and
//! the wrong answer: the patch it names was replaced, its files are often
//! no longer served, and the copy the package manager installed is the
//! hosted patch's build, on which the record is skipped
//! (`patch_superseded`) without reading one of them. So:
//!
//!   * such a record sits out the staging gate, offline and online, and
//!     the other records are applied;
//!   * the server is still asked for its files, so a copy the record
//!     applies to is patched when they are served;
//!   * a copy the record applies to, with no file to be had, fails by
//!     name, and the records beside it are applied;
//!   * a record nothing supersedes stops the run as before, and so does
//!     every record of a global run, which reads no lockfile.

use std::path::{Path, PathBuf};

use crate::apply_fixture::{
    install_npm_pkg, one_file, patch_record, run_apply, run_gem, run_gem_apply, stage_blob,
    write_manifest, GEM_QUALIFIED_PURL, MM_AFTER, MM_BEFORE,
};
use crate::common::envelope::{event_for, parse_json_envelope, warning_codes};
use crate::common::git_sha256;
use crate::hosted_superseded_record::{gem_b_patched, hosted_gem_project, WIRED_UUID};

const SUPERSEDED: &str = "patch_superseded";
const PURL: &str = "pkg:npm/left-pad@1.3.0";
const OTHER_PURL: &str = "pkg:npm/widget@1.0.0";
/// The patch the manifest records.
const RECORDED: &str = "aaaaaaaa-0000-4000-8000-000000000001";
/// The patch the lockfile wires.
const WIRED: &str = "bbbbbbbb-0000-4000-8000-000000000002";
const OTHER_UUID: &str = "cccccccc-0000-4000-8000-000000000003";
const TOKEN: &str = "44444444-4444-4444-8444-444444444444";
/// What the recorded patch writes, and what the wired one installs.
const RECORDED_AFTER: &[u8] = b"module.exports = 'the recorded patch';\n";
const WIRED_AFTER: &[u8] = b"module.exports = 'the wired patch';\n";
const REGISTRY_URL: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";

fn wired_url() -> String {
    format!("https://patch.socket.dev/patch/npm/left-pad/1.3.0/{TOKEN}/{WIRED}/left-pad-1.3.0.tgz")
}

/// A project that depends on `left-pad@1.3.0` and `widget@1.0.0`, with a
/// record for each: `left-pad` at the patch `RECORDED`, whose patched file
/// is nowhere under `.socket/`, and `widget` at a patch of its own, whose
/// file is in `.socket/blobs/` when `widget_blob`. The lock resolves
/// `left-pad` from `resolved`, and its installed copy holds `installed`.
/// Returns the installed `index.js` of each.
fn project(root: &Path, resolved: &str, installed: &[u8], widget_blob: bool) -> (PathBuf, PathBuf) {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "apply-suite-root", "version": "0.0.0", "dependencies": { "left-pad": "1.3.0", "widget": "1.0.0" } }"#,
    )
    .unwrap();
    let lock = serde_json::json!({
        "name": "apply-suite-root",
        "version": "0.0.0",
        "lockfileVersion": 3,
        "requires": true,
        "packages": {
            "": {
                "name": "apply-suite-root",
                "version": "0.0.0",
                "dependencies": { "left-pad": "1.3.0", "widget": "1.0.0" }
            },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": resolved,
                "integrity": "sha512-left-pad=="
            },
            "node_modules/widget": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/widget/-/widget-1.0.0.tgz",
                "integrity": "sha512-widget=="
            }
        }
    });
    let mut lock_bytes = serde_json::to_vec_pretty(&lock).unwrap();
    lock_bytes.push(b'\n');
    std::fs::write(root.join("package-lock.json"), lock_bytes).unwrap();
    write_manifest(
        root,
        serde_json::json!({
            PURL: patch_record(
                RECORDED,
                one_file("package/index.js", MM_BEFORE, RECORDED_AFTER),
            ),
            OTHER_PURL: patch_record(
                OTHER_UUID,
                one_file("package/index.js", MM_BEFORE, MM_AFTER),
            ),
        }),
    );
    if widget_blob {
        stage_blob(root, &git_sha256(MM_AFTER), MM_AFTER);
    }
    (
        install_npm_pkg(root, "left-pad", "1.3.0", Some(installed)),
        install_npm_pkg(root, "widget", "1.0.0", Some(MM_BEFORE)),
    )
}

fn assert_superseded(env: &serde_json::Value, purl: &str, wired: &str) {
    let event = event_for(env, purl);
    assert_eq!(event["action"], "skipped", "{env:#}");
    assert_eq!(event["errorCode"], SUPERSEDED, "{env:#}");
    assert!(
        event["reason"].as_str().unwrap_or_default().contains(wired),
        "the reason names the wired patch: {event:#}"
    );
}

/// Offline, with the record's file nowhere: the run applies the record
/// beside it and exits 0. Under a lock with no hosted patch the same
/// project stops at the staging gate, as it always has.
#[test]
fn an_offline_run_does_not_stop_for_the_files_of_a_superseded_record() {
    let wired = tempfile::tempdir().unwrap();
    let (left_pad, widget) = project(wired.path(), &wired_url(), WIRED_AFTER, true);
    let (code, stdout, stderr) = run_apply(wired.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "success", "{env:#}");
    assert_superseded(&env, PURL, WIRED);
    assert_eq!(event_for(&env, OTHER_PURL)["action"], "applied", "{env:#}");
    assert!(
        !warning_codes(&env).contains(&"offline_missing_sources".to_string()),
        "{env:#}"
    );
    assert_eq!(std::fs::read(&widget).unwrap(), MM_AFTER);
    assert_eq!(
        std::fs::read(&left_pad).unwrap(),
        WIRED_AFTER,
        "the wired patch's build is left as the install brought it"
    );

    let plain = tempfile::tempdir().unwrap();
    let (_, widget) = project(plain.path(), REGISTRY_URL, WIRED_AFTER, true);
    let (code, stdout, stderr) = run_apply(plain.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert!(
        warning_codes(&env).contains(&"offline_missing_sources".to_string()),
        "{env:#}"
    );
    assert!(!stdout.contains(SUPERSEDED), "{env:#}");
    assert_eq!(
        std::fs::read(&widget).unwrap(),
        MM_BEFORE,
        "a run stopped at the gate applies nothing"
    );
}

/// What a person reads: the skip and its count, and no word of a missing
/// source.
#[test]
fn the_offline_run_says_superseded_and_nothing_of_a_missing_source() {
    let tmp = tempfile::tempdir().unwrap();
    project(tmp.path(), &wired_url(), WIRED_AFTER, true);
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "{out}");
    assert!(
        stderr.contains(&format!(
            "{PURL}: the recorded patch is superseded by the lockfile-wired hosted patch {WIRED}"
        )),
        "{out}"
    );
    assert!(out.contains("1 superseded"), "{out}");
    for wrong in ["no local source", "socket-patch repair", "Failed to patch"] {
        assert!(!out.contains(wrong), "must not say {wrong:?}: {out}");
    }
}

/// Online, with a server that serves none of the record's files (a patch
/// that was replaced): the run asks for them, goes on without them and
/// exits 0. Under a lock with no hosted patch it stops, as it always has.
#[tokio::test]
async fn an_online_run_does_not_stop_for_files_the_server_no_longer_serves() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&mock)
        .await;
    let run = |root: PathBuf, uri: String| {
        tokio::task::spawn_blocking(move || {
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
    };

    let wired = tempfile::tempdir().unwrap();
    let (left_pad, widget) = project(wired.path(), &wired_url(), WIRED_AFTER, true);
    let (code, stdout, stderr) = run(wired.path().to_path_buf(), mock.uri()).await.unwrap();
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "success", "{env:#}");
    assert_superseded(&env, PURL, WIRED);
    assert_eq!(event_for(&env, OTHER_PURL)["action"], "applied", "{env:#}");
    assert!(
        !warning_codes(&env).contains(&"sources_download_failed".to_string()),
        "{env:#}"
    );
    assert_eq!(std::fs::read(&widget).unwrap(), MM_AFTER);
    assert_eq!(std::fs::read(&left_pad).unwrap(), WIRED_AFTER);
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
            git_sha256(RECORDED_AFTER)
        )],
        "the record's file is asked for: a copy it applies to would need it"
    );

    // A person is not told of a download the run did not need: this one
    // fails on every install until the record is gone.
    let human = tempfile::tempdir().unwrap();
    project(human.path(), &wired_url(), WIRED_AFTER, true);
    let (root, uri) = (human.path().to_path_buf(), mock.uri());
    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_apply(
            &root,
            &[],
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
    assert!(
        stderr.contains("the recorded patch is superseded")
            && !stderr.contains("Failed to download"),
        "{stderr}"
    );

    let plain = tempfile::tempdir().unwrap();
    project(plain.path(), REGISTRY_URL, WIRED_AFTER, true);
    let (code, stdout, stderr) = run(plain.path().to_path_buf(), mock.uri()).await.unwrap();
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert!(
        warning_codes(&env).contains(&"sources_download_failed".to_string()),
        "{env:#}"
    );
    assert!(!stdout.contains(SUPERSEDED), "{env:#}");
}

/// Online, with a server that still serves the record's file, and a copy
/// the install has not caught up on (the record's original bytes): the
/// record is applied as it always was. The gate is the only thing that
/// changed.
#[tokio::test]
async fn a_served_file_still_patches_a_copy_the_record_applies_to() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(RECORDED_AFTER.to_vec()))
        .mount(&mock)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let (left_pad, _) = project(tmp.path(), &wired_url(), MM_BEFORE, true);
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
    assert_eq!(event_for(&env, PURL)["action"], "applied", "{env:#}");
    assert!(!stdout.contains(SUPERSEDED), "{env:#}");
    assert_eq!(std::fs::read(&left_pad).unwrap(), RECORDED_AFTER);
}

/// A copy the record still applies to, and no file to patch it with: the
/// record fails by name and the run exits 1, but the record beside it is
/// applied. The skip never hides a copy `apply` could not patch.
#[test]
fn a_copy_the_record_applies_to_fails_by_name_without_its_files() {
    let tmp = tempfile::tempdir().unwrap();
    let (left_pad, widget) = project(tmp.path(), &wired_url(), MM_BEFORE, true);
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    let event = event_for(&env, PURL);
    assert_eq!(event["action"], "failed", "{env:#}");
    assert_eq!(event["cause"], "blob_missing", "{env:#}");
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains(&format!("The lockfile wires the hosted patch {WIRED}"))
            && error.contains("socket-patch repair"),
        "the error says what puts the copy right: {error}"
    );
    assert!(!stdout.contains(SUPERSEDED), "{env:#}");
    assert_eq!(event_for(&env, OTHER_PURL)["action"], "applied", "{env:#}");
    assert_eq!(std::fs::read(&widget).unwrap(), MM_AFTER);
    assert_eq!(
        std::fs::read(&left_pad).unwrap(),
        MM_BEFORE,
        "nothing is written to the copy"
    );

    // A person reads the same remedy after the error; `--silent` keeps
    // the error alone.
    let again = tempfile::tempdir().unwrap();
    project(again.path(), &wired_url(), MM_BEFORE, true);
    let (code, _, stderr) = run_apply(again.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains(&format!(
            "Error: Failed to patch {PURL}: Cannot apply patch"
        )) && stderr.contains(&format!(
            "Note: {PURL}: The lockfile wires the hosted patch {WIRED}"
        )),
        "{stderr}"
    );
    let (code, _, stderr) = run_apply(again.path(), &["--offline", "--silent"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("Error: Failed to patch") && !stderr.contains("Note:"),
        "{stderr}"
    );
}

/// A record nothing supersedes still stops the run, and is the only one
/// named: the superseded record beside it is not why.
#[test]
fn a_record_nothing_supersedes_still_stops_the_run() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, widget) = project(tmp.path(), &wired_url(), WIRED_AFTER, false);
    let (code, _, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("1 patch has no local source and --offline is set")
            && stderr.contains(OTHER_PURL)
            && !stderr.contains(PURL),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&widget).unwrap(), MM_BEFORE);
}

/// The patch service publishes a pure-Ruby gem's patch under
/// `?platform=ruby`, and agent mode records it under that purl. The pin
/// of the gem supersedes that record too.
#[test]
fn a_ruby_platform_gem_record_sits_out_the_gate_too() {
    let tmp = tempfile::tempdir().unwrap();
    let file = hosted_gem_project(tmp.path(), WIRED_UUID, &gem_b_patched());
    std::fs::remove_dir_all(tmp.path().join(".socket/blobs")).unwrap();

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--json"]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_superseded(&env, GEM_QUALIFIED_PURL, WIRED_UUID);
    assert_eq!(std::fs::read(&file).unwrap(), gem_b_patched());
}

/// A global run targets no project and reads no lockfile: every record
/// needs its files, as before.
#[test]
fn a_global_run_still_needs_every_file() {
    let tmp = tempfile::tempdir().unwrap();
    hosted_gem_project(tmp.path(), WIRED_UUID, &gem_b_patched());
    std::fs::remove_dir_all(tmp.path().join(".socket/blobs")).unwrap();
    let home = tmp.path().join("vendor/bundle/ruby/3.4.0");

    let (code, stdout, stderr) = run_gem(
        tmp.path(),
        &["apply", "--offline", "--ecosystems", "gem", "-g", "--json"],
        &[("GEM_HOME", home.to_str().unwrap())],
    );
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert!(
        warning_codes(&env).contains(&"offline_missing_sources".to_string()),
        "{env:#}"
    );
    assert!(!stdout.contains(SUPERSEDED), "{env:#}");
}

/// A dry run reads no patch file, so it must not call that copy
/// patchable: it fails the record for the file the write would not find,
/// as the run itself does, and writes nothing. A copy that holds the
/// wired patch's build is the skip in a dry run too.
#[test]
fn a_dry_run_fails_the_copy_the_write_would_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let (left_pad, widget) = project(tmp.path(), &wired_url(), MM_BEFORE, true);
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--dry-run", "--json"], &[]);
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    let event = event_for(&env, PURL);
    assert_eq!(event["action"], "failed", "{env:#}");
    assert_eq!(event["cause"], "blob_missing", "{env:#}");
    assert!(
        event["error"]
            .as_str()
            .unwrap_or_default()
            .contains(&format!("The lockfile wires the hosted patch {WIRED}")),
        "{event:#}"
    );
    assert_eq!(event_for(&env, OTHER_PURL)["action"], "verified", "{env:#}");
    assert_eq!(std::fs::read(&left_pad).unwrap(), MM_BEFORE);
    assert_eq!(std::fs::read(&widget).unwrap(), MM_BEFORE);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--dry-run"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stdout.contains("1 package cannot be patched")
            && stderr.contains(&format!(
                "Error: Failed to patch {PURL}: Cannot apply patch"
            ))
            && stderr.contains(&format!(
                "Note: {PURL}: The lockfile wires the hosted patch {WIRED}"
            )),
        "stdout: {stdout}\nstderr: {stderr}"
    );

    let wired = tempfile::tempdir().unwrap();
    project(wired.path(), &wired_url(), WIRED_AFTER, true);
    let (code, stdout, stderr) =
        run_apply(wired.path(), &["--offline", "--dry-run", "--json"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert_superseded(&parse_json_envelope(&stdout), PURL, WIRED);
}
