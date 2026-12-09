//! A manifest record that a hosted pin superseded is skipped, not failed.
//!
//! A project patched in agent mode keeps a record in
//! `.socket/manifest.json` and runs `apply` after every install. When a
//! hosted scan then pins the same package release to another patch, the
//! install brings that patch's files, which are neither side of the
//! record: `apply` failed on the first file's hash, or before that when
//! the record's own files were neither committed nor served any more.
//! Such a record now sits the run out under `superseded_by_hosted`, needs
//! none of its files, and is no drift to `apply --check`.

use std::path::{Path, PathBuf};

use crate::apply_fixture::{
    install_npm_pkg, one_file, patch_record, run_apply, stage_blob, write_manifest, MM_AFTER,
    MM_BEFORE,
};
use crate::common::envelope::{event_for, parse_json_envelope, warning_codes};
use crate::common::git_sha256;

const PURL: &str = "pkg:npm/left-pad@1.3.0";
const OTHER_PURL: &str = "pkg:npm/widget@1.0.0";
/// The patch the manifest records.
const RECORDED: &str = "aaaaaaaa-0000-4000-8000-000000000001";
/// The patch the lockfile pins.
const HOSTED: &str = "bbbbbbbb-0000-4000-8000-000000000002";
const OTHER_UUID: &str = "cccccccc-0000-4000-8000-000000000003";
const TOKEN: &str = "44444444-4444-4444-8444-444444444444";
/// What the recorded patch writes, and what the hosted one installs.
const RECORDED_AFTER: &[u8] = b"module.exports = 'the recorded patch';\n";
const HOSTED_AFTER: &[u8] = b"module.exports = 'the hosted patch';\n";
const REGISTRY_URL: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";

fn hosted_url(uuid: &str) -> String {
    format!("https://patch.socket.dev/patch/npm/left-pad/1.3.0/{TOKEN}/{uuid}/left-pad-1.3.0.tgz")
}

/// A project that depends on `left-pad@1.3.0` and `widget@1.0.0`, with a
/// record for each: `left-pad` at the patch `RECORDED`, whose patched file
/// is nowhere under `.socket/`, and `widget` at a patch of its own, whose
/// file is `.socket/blobs/` when `widget_blob`. The lock resolves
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

fn assert_superseded_event(env: &serde_json::Value) {
    let event = event_for(env, PURL);
    assert_eq!(event["action"], "skipped", "{env:#}");
    assert_eq!(event["errorCode"], "superseded_by_hosted", "{env:#}");
    assert_eq!(
        event["uuid"], RECORDED,
        "the event is the record's: {env:#}"
    );
    let reason = event["reason"].as_str().unwrap();
    assert!(
        reason.contains("bbbbbbbb") && reason.contains("package-lock.json"),
        "the reason names the pinned patch and where it is pinned: {reason}"
    );
    assert!(
        warning_codes(env).contains(&"superseded_by_hosted".to_string()),
        "{env:#}"
    );
}

/// With a server that answers every blob request, the run asks for the
/// other record's file alone: the superseded record needs none of its
/// own, and the record beside it applies as ever.
#[tokio::test]
async fn a_superseded_record_is_skipped_and_none_of_its_files_is_fetched() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let tmp = tempfile::tempdir().unwrap();
    let (left_pad, widget) = project(tmp.path(), &hosted_url(HOSTED), HOSTED_AFTER, false);

    // Every blob request is answered with widget's patched bytes: one for
    // the superseded record's file would fail its hash check, and is
    // counted below.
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
    assert_eq!(env["status"], "success", "{env:#}");
    assert_superseded_event(&env);
    assert_eq!(event_for(&env, OTHER_PURL)["action"], "applied", "{env:#}");
    assert_eq!(std::fs::read(&widget).unwrap(), MM_AFTER);
    assert_eq!(
        std::fs::read(&left_pad).unwrap(),
        HOSTED_AFTER,
        "the hosted patch's file is left as the install brought it"
    );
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
        "no file of the superseded record is asked for"
    );
}

/// The record's files are nowhere and the server serves none of them (a
/// patch that was replaced): the run still exits 0. Without the pin the
/// same project fails, as it always has.
#[tokio::test]
async fn a_superseded_record_whose_files_are_not_served_does_not_fail_the_run() {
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

    let pinned = tempfile::tempdir().unwrap();
    project(pinned.path(), &hosted_url(HOSTED), HOSTED_AFTER, true);
    let (code, stdout, stderr) = run(pinned.path().to_path_buf(), mock.uri()).await.unwrap();
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_superseded_event(&env);
    assert_eq!(event_for(&env, OTHER_PURL)["action"], "applied", "{env:#}");
    let requests = mock.received_requests().await.unwrap().len();
    assert_eq!(requests, 0, "every file the run needs is on disk");

    // The control: the lock resolves the package from its registry.
    let unpinned = tempfile::tempdir().unwrap();
    project(unpinned.path(), REGISTRY_URL, HOSTED_AFTER, true);
    let (code, stdout, stderr) = run(unpinned.path().to_path_buf(), mock.uri())
        .await
        .unwrap();
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert!(
        !stdout.contains("superseded_by_hosted"),
        "nothing supersedes the record: {env:#}"
    );
}

/// The record's files are committed: before, the run failed on the first
/// file, whose bytes are the hosted patch's. The copy is left untouched,
/// offline as well.
#[test]
fn a_superseded_record_with_its_files_committed_is_not_applied_over_the_hosted_copy() {
    let pinned = tempfile::tempdir().unwrap();
    let (left_pad, _) = project(pinned.path(), &hosted_url(HOSTED), HOSTED_AFTER, true);
    stage_blob(pinned.path(), &git_sha256(RECORDED_AFTER), RECORDED_AFTER);
    let (code, stdout, stderr) = run_apply(pinned.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert_superseded_event(&parse_json_envelope(&stdout));
    assert_eq!(std::fs::read(&left_pad).unwrap(), HOSTED_AFTER);

    // The control: with no pin, the copy's bytes are a conflict.
    let unpinned = tempfile::tempdir().unwrap();
    let (left_pad, _) = project(unpinned.path(), REGISTRY_URL, HOSTED_AFTER, true);
    stage_blob(unpinned.path(), &git_sha256(RECORDED_AFTER), RECORDED_AFTER);
    let (code, stdout, stderr) = run_apply(unpinned.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(event_for(&env, PURL)["action"], "failed", "{env:#}");
    assert_eq!(std::fs::read(&left_pad).unwrap(), HOSTED_AFTER);
}

/// A person is told which patch is installed instead, where it is pinned
/// and what to do with the record; `--silent` prints nothing; a dry run
/// says the same and writes nothing.
#[test]
fn the_notice_names_both_patches_and_silent_mutes_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, widget) = project(tmp.path(), &hosted_url(HOSTED), HOSTED_AFTER, true);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--dry-run"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let notice = "Warning: pkg:npm/left-pad@1.3.0: The hosted patch bbbbbbbb pinned in \
                  package-lock.json replaces the patch aaaaaaaa this record names, and an \
                  install brings the hosted patch's files; the record is skipped. Delete its \
                  entry from the patch manifest (.socket/manifest.json)";
    assert!(stderr.contains(notice), "{stderr}");
    assert_eq!(std::fs::read(&widget).unwrap(), MM_BEFORE);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--silent"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.is_empty() && stderr.is_empty(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(std::fs::read(&widget).unwrap(), MM_AFTER);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains(notice), "{stderr}");
    assert!(
        !stdout.contains("left-pad"),
        "the record is no part of the run's result: {stdout}"
    );
}

/// `apply --check` reads the record the same way: it is not drift. With
/// no pin the same copy is.
#[test]
fn check_does_not_call_a_superseded_record_drift() {
    let pinned = tempfile::tempdir().unwrap();
    let (_, widget) = project(pinned.path(), &hosted_url(HOSTED), HOSTED_AFTER, true);
    std::fs::write(&widget, MM_AFTER).unwrap();
    let (code, stdout, stderr) = run_apply(pinned.path(), &["--check", "--json"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_superseded_event(&env);
    assert_eq!(
        event_for(&env, OTHER_PURL)["errorCode"],
        "already_patched",
        "the record beside it is checked as ever: {env:#}"
    );
    let (code, _, stderr) = run_apply(pinned.path(), &["--check"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("Warning: pkg:npm/left-pad@1.3.0: The hosted patch bbbbbbbb"),
        "{stderr}"
    );

    let unpinned = tempfile::tempdir().unwrap();
    let (_, widget) = project(unpinned.path(), REGISTRY_URL, HOSTED_AFTER, true);
    std::fs::write(&widget, MM_AFTER).unwrap();
    let (code, stdout, stderr) = run_apply(unpinned.path(), &["--check", "--json"], &[]);
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
}

/// A pin of the record's own patch supersedes nothing: the record applies
/// to an unpatched copy as it did before.
#[test]
fn a_record_whose_own_patch_is_pinned_still_applies() {
    let tmp = tempfile::tempdir().unwrap();
    let (left_pad, _) = project(tmp.path(), &hosted_url(RECORDED), MM_BEFORE, true);
    stage_blob(tmp.path(), &git_sha256(RECORDED_AFTER), RECORDED_AFTER);
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(event_for(&env, PURL)["action"], "applied", "{env:#}");
    assert!(!stdout.contains("superseded_by_hosted"), "{env:#}");
    assert_eq!(std::fs::read(&left_pad).unwrap(), RECORDED_AFTER);
}

/// `--ecosystems` narrows what the run is about: a record outside it is
/// not named, superseded or not.
#[test]
fn a_superseded_record_outside_the_ecosystem_scope_is_not_named() {
    let tmp = tempfile::tempdir().unwrap();
    project(tmp.path(), &hosted_url(HOSTED), HOSTED_AFTER, true);
    let (code, stdout, stderr) = run_apply(
        tmp.path(),
        &["--offline", "--json", "--ecosystems", "pypi"],
        &[],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(!stdout.contains("superseded_by_hosted"), "{stdout}");
}

/// The lockfiles that count are those of the tree the run patches. With
/// `--manifest-path` into another project, that project's pin supersedes
/// nothing here, and a pin here supersedes a record read from there; the
/// notice then names the manifest the run read.
#[test]
fn the_pin_is_read_from_the_tree_the_run_patches() {
    // The manifest's project pins the hosted patch; this tree does not.
    let theirs = tempfile::tempdir().unwrap();
    project(theirs.path(), &hosted_url(HOSTED), HOSTED_AFTER, true);
    stage_blob(theirs.path(), &git_sha256(RECORDED_AFTER), RECORDED_AFTER);
    let here = tempfile::tempdir().unwrap();
    let (left_pad, _) = project(here.path(), REGISTRY_URL, MM_BEFORE, false);
    std::fs::remove_dir_all(here.path().join(".socket")).unwrap();
    let manifest = theirs.path().join(".socket/manifest.json");
    let manifest = manifest.to_str().unwrap();
    let (code, stdout, stderr) = run_apply(
        here.path(),
        &["--offline", "--json", "--manifest-path", manifest],
        &[],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(event_for(&env, PURL)["action"], "applied", "{env:#}");
    assert!(!stdout.contains("superseded_by_hosted"), "{env:#}");
    assert_eq!(std::fs::read(&left_pad).unwrap(), RECORDED_AFTER);

    // The other way round: this tree pins it, the manifest's does not.
    let theirs = tempfile::tempdir().unwrap();
    project(theirs.path(), REGISTRY_URL, MM_BEFORE, true);
    let here = tempfile::tempdir().unwrap();
    let (left_pad, _) = project(here.path(), &hosted_url(HOSTED), HOSTED_AFTER, false);
    std::fs::remove_dir_all(here.path().join(".socket")).unwrap();
    let manifest = theirs.path().join(".socket/manifest.json");
    let manifest = manifest.to_str().unwrap();
    let (code, stdout, stderr) = run_apply(
        here.path(),
        &["--offline", "--json", "--manifest-path", manifest],
        &[],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert_superseded_event(&env);
    let reason = event_for(&env, PURL)["reason"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        reason.ends_with(&format!("from the patch manifest ({manifest})")),
        "{reason}"
    );
    assert_eq!(std::fs::read(&left_pad).unwrap(), HOSTED_AFTER);
}

/// A pin that does not decide every installed copy supersedes nothing: a
/// parent that bundles its own copy of the release installs it beside
/// the pinned one, and the record still has that copy to patch.
#[test]
fn a_pin_beside_a_bundled_copy_of_the_release_supersedes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    project(tmp.path(), &hosted_url(HOSTED), HOSTED_AFTER, true);
    stage_blob(tmp.path(), &git_sha256(RECORDED_AFTER), RECORDED_AFTER);
    let lock_path = tmp.path().join("package-lock.json");
    let mut lock: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&lock_path).unwrap()).unwrap();
    lock["packages"]["node_modules/parent"] = serde_json::json!({
        "version": "2.0.0",
        "resolved": "https://registry.npmjs.org/parent/-/parent-2.0.0.tgz",
        "integrity": "sha512-parent==",
        "bundleDependencies": ["left-pad"],
        "dependencies": { "left-pad": "1.3.0" }
    });
    lock["packages"]["node_modules/parent/node_modules/left-pad"] =
        serde_json::json!({ "version": "1.3.0", "inBundle": true });
    std::fs::write(&lock_path, serde_json::to_vec_pretty(&lock).unwrap()).unwrap();
    let bundled = install_npm_pkg(
        &tmp.path().join("node_modules/parent"),
        "left-pad",
        "1.3.0",
        Some(MM_BEFORE),
    );
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    assert!(
        !stdout.contains("superseded_by_hosted"),
        "exit {code}\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        std::fs::read(&bundled).unwrap(),
        RECORDED_AFTER,
        "exit {code}\nstdout: {stdout}\nstderr: {stderr}"
    );
}

/// A pin a build may bypass supersedes nothing either. npm 12 does not
/// read a shrinkwrap that has no `package-lock.json` beside it and
/// installs the package from the registry, so the record may still have
/// that copy to patch: it applies as it did before.
#[test]
fn a_pin_only_a_shrinkwrap_holds_supersedes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (left_pad, _) = project(tmp.path(), &hosted_url(HOSTED), MM_BEFORE, true);
    stage_blob(tmp.path(), &git_sha256(RECORDED_AFTER), RECORDED_AFTER);
    std::fs::rename(
        tmp.path().join("package-lock.json"),
        tmp.path().join("npm-shrinkwrap.json"),
    )
    .unwrap();
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    assert!(
        !stdout.contains("superseded_by_hosted"),
        "exit {code}\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        std::fs::read(&left_pad).unwrap(),
        RECORDED_AFTER,
        "exit {code}\nstdout: {stdout}\nstderr: {stderr}"
    );
}

/// A refused run names the superseded record as well, `--check` included:
/// the record beside it is why the run is refused, not this one.
#[test]
fn a_refused_run_still_names_the_superseded_record() {
    let tmp = tempfile::tempdir().unwrap();
    project(tmp.path(), &hosted_url(HOSTED), HOSTED_AFTER, true);
    std::fs::write(tmp.path().join(".pnp.cjs"), "// pnp loader stub\n").unwrap();
    for extra in [None, Some("--check")] {
        let mut args = vec!["--offline", "--json"];
        args.extend(extra);
        let (code, stdout, stderr) = run_apply(tmp.path(), &args, &[]);
        assert_eq!(code, 1, "{args:?}: stdout: {stdout}\nstderr: {stderr}");
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["error"]["code"], "yarn_pnp_unsupported", "{env:#}");
        let event = event_for(&env, PURL);
        assert_eq!(
            event["errorCode"], "superseded_by_hosted",
            "{args:?}: {env:#}"
        );
    }
}

/// The patch service publishes a pure-Ruby gem's patch under
/// `?platform=ruby`, and agent mode records it under that purl. It is the
/// record of the gem itself, not of one platform build: a hosted pin of
/// the gem at another patch supersedes it.
#[test]
fn a_ruby_platform_gem_record_is_superseded_by_the_pin_of_its_gem() {
    const GEM_RECORD: &str = "pkg:gem/rails@7.0.0?platform=ruby";
    let tmp = tempfile::tempdir().unwrap();
    let registry = format!("https://patch.socket.dev/patch-registry/gem/{TOKEN}/{HOSTED}/");
    std::fs::write(
        tmp.path().join("Gemfile"),
        format!(
            "source \"https://rubygems.org\"\ngem \"rails\", \"7.0.0\", source: \"{registry}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("Gemfile.lock"),
        format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n\n\
             GEM\n  remote: {registry}\n  specs:\n    rails (7.0.0)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (= 7.0.0)!\n\n\
             BUNDLED WITH\n   2.5.9\n"
        ),
    )
    .unwrap();
    write_manifest(
        tmp.path(),
        serde_json::json!({
            GEM_RECORD: patch_record(RECORDED, one_file("lib/rails.rb", MM_BEFORE, MM_AFTER)),
        }),
    );

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    let event = event_for(&env, GEM_RECORD);
    assert_eq!(event["action"], "skipped", "{env:#}");
    assert_eq!(event["errorCode"], "superseded_by_hosted", "{env:#}");
    assert!(
        event["reason"].as_str().unwrap().contains("Gemfile.lock"),
        "the reason names where the gem is pinned: {env:#}"
    );
}
