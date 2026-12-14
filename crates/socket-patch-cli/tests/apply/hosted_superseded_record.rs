//! `apply` and `apply --check` over a manifest record that a hosted patch
//! superseded (#2588).
//!
//! An agent-mode project records patch A in `.socket/manifest.json`. A
//! later `scan --mode hosted` wires a NEWER patch B of the same release
//! into the lockfile and leaves record A where it was. The package
//! manager then installs B's build, whose files are neither side of
//! record A. `apply` (the step agent mode told the project to run after
//! every install) used to fail on that copy, in a gem's case with "The gem
//! was edited after it was installed", and `apply --check` reported drift.
//!
//! The lockfile owns that package now, as `vex` (`vex_record_superseded`)
//! and `rollback` (`rollback_record_superseded`) already say. So:
//!
//!   * the record is a `skipped` / `patch_superseded` event that names
//!     the wired patch, the run exits 0 and the copy is left as it is;
//!   * `apply --check` calls it no drift;
//!   * only a failure the superseding patch explains is skipped. A copy
//!     at the record's original bytes is still patched, a record the
//!     lockfile wires itself (the same uuid) still fails on an edited
//!     copy, and so does a record no hosted pin supersedes.
//!
//! All offline: the real binary over synthetic trees.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::apply_fixture::{
    install_gem, install_npm_pkg, one_file, patch_record, run_apply, run_gem, run_gem_apply,
    stage_blob, write_manifest, GEM_PRISTINE, GEM_QUALIFIED_PURL,
};
use crate::common::envelope::{assert_envelope_invariants, events, parse_json_envelope};
use crate::common::git_sha256;

const SUPERSEDED: &str = "patch_superseded";
/// The agent-mode record's patch (A).
const RECORD_UUID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
/// The patch the lockfile wires (B).
pub(crate) const WIRED_UUID: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const TOKEN: &str = "11111111-1111-4111-8111-111111111111";

fn gem_a_patched() -> Vec<u8> {
    [GEM_PRISTINE, b"\n# SOCKET-PATCHED rack\n"].concat()
}

pub(crate) fn gem_b_patched() -> Vec<u8> {
    [GEM_PRISTINE, b"\n# SOCKET-PATCHED-V2 rack\n"].concat()
}

/// A gem project after `scan --mode hosted` wired patch `wired` for
/// `rack 3.1.0`: the Gemfile and lock name the patch registry, the
/// manifest still holds the `?platform=ruby` record of patch A, and the
/// project's own `vendor/bundle` holds `installed`. Returns the gem file.
pub(crate) fn hosted_gem_project(root: &Path, wired: &str, installed: &[u8]) -> PathBuf {
    let file = install_gem(root, "rack-3.1.0", "lib/rack.rb", installed);
    let patched = gem_a_patched();
    write_manifest(
        root,
        json!({
            GEM_QUALIFIED_PURL: patch_record(
                RECORD_UUID,
                one_file("lib/rack.rb", GEM_PRISTINE, &patched),
            )
        }),
    );
    stage_blob(root, &git_sha256(&patched), &patched);
    let registry = format!("https://patch.socket.dev/patch-registry/gem/{TOKEN}/{wired}/");
    std::fs::write(
        root.join("Gemfile"),
        format!(
            "source \"https://rubygems.org\"\n\ngem \"rack\", \"3.1.0\", source: \"{registry}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("Gemfile.lock"),
        format!(
            "GEM\n  remote: {registry}\n  specs:\n    rack (3.1.0)\n\n\
             GEM\n  remote: https://rubygems.org/\n  specs:\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= 3.1.0)!\n\n\
             CHECKSUMS\n  rack (3.1.0) sha256={}\n\nBUNDLED WITH\n   2.5.22\n",
            "c".repeat(64)
        ),
    )
    .unwrap();
    file
}

/// The `skipped` / `patch_superseded` event of `purl`.
fn superseded_event<'a>(v: &'a Value, purl: &str) -> &'a Value {
    events(v)
        .iter()
        .find(|e| e["action"] == "skipped" && e["errorCode"] == SUPERSEDED && e["purl"] == purl)
        .unwrap_or_else(|| panic!("no skipped/{SUPERSEDED} event for {purl}: {v:#}"))
}

fn failed_events(v: &Value) -> Vec<&Value> {
    events(v)
        .iter()
        .filter(|e| e["action"] == "failed")
        .collect()
}

/// The issue's CI step: `apply` over the copy Bundler installed from the
/// hosted patch. It exits 0, leaves the copy alone, blames nobody and
/// names the patch the lockfile wires.
#[test]
fn apply_skips_a_gem_record_the_lockfile_wired_patch_superseded() {
    let tmp = tempfile::tempdir().unwrap();
    let file = hosted_gem_project(tmp.path(), WIRED_UUID, &gem_b_patched());

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &[]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        gem_b_patched(),
        "the hosted build must be left as it is"
    );
    for wrong in [
        "Failed to patch",
        "no matching variant",
        "The gem was edited",
        "bundle pristine",
        "1 failed",
    ] {
        assert!(!out.contains(wrong), "must not say {wrong:?}: {out}");
    }
    assert!(
        stderr.contains(&format!(
            "{GEM_QUALIFIED_PURL}: the recorded patch is superseded by the lockfile-wired hosted \
             patch {WIRED_UUID}"
        )),
        "{out}"
    );
    assert!(out.contains("1 superseded"), "{out}");
}

/// `--json`: one `skipped` / `patch_superseded` event for the record and
/// no failure.
#[test]
fn apply_json_reports_the_superseded_gem_record_as_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    hosted_gem_project(tmp.path(), WIRED_UUID, &gem_b_patched());

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_envelope_invariants(&v, "apply");
    assert_eq!(code, 0, "{v:#}\n{stderr}");
    assert_eq!(v["status"], "success", "{v:#}");
    assert!(failed_events(&v).is_empty(), "{v:#}");
    let event = superseded_event(&v, GEM_QUALIFIED_PURL);
    let reason = event["reason"].as_str().unwrap_or_default();
    assert!(reason.contains(WIRED_UUID), "{event:#}");
    assert!(
        reason.contains("rack-3.1.0"),
        "the copy is named: {event:#}"
    );
}

/// `apply --check`, the CI guard: a superseded record is no drift.
#[test]
fn check_calls_a_superseded_gem_record_no_drift() {
    let tmp = tempfile::tempdir().unwrap();
    let file = hosted_gem_project(tmp.path(), WIRED_UUID, &gem_b_patched());

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--check"]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("OUT OF SYNC"), "{out}");
    assert!(out.contains("1 patch superseded, skipped"), "{out}");
    assert!(stderr.contains(WIRED_UUID), "{out}");

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--check", "--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v:#}\n{stderr}");
    assert!(failed_events(&v).is_empty(), "{v:#}");
    superseded_event(&v, GEM_QUALIFIED_PURL);
    assert_eq!(std::fs::read(&file).unwrap(), gem_b_patched());
}

/// The same patch in both modes (the issue's control): the copy holds the
/// record's patched bytes, and the run is "already patched" as before.
#[test]
fn a_record_the_lockfile_wires_itself_is_already_patched() {
    let tmp = tempfile::tempdir().unwrap();
    hosted_gem_project(tmp.path(), RECORD_UUID, &gem_a_patched());

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v:#}\n{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{v:#}");
}

/// Only another patch's pin supersedes a record. A copy that is neither
/// side of the record the lockfile itself wires was edited: it fails.
#[test]
fn an_edited_copy_of_the_wired_record_still_fails() {
    let tmp = tempfile::tempdir().unwrap();
    hosted_gem_project(tmp.path(), RECORD_UUID, &gem_b_patched());

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 1, "{v:#}\n{stderr}");
    assert_eq!(failed_events(&v).len(), 1, "{v:#}");
    assert!(!stdout.contains(SUPERSEDED), "{v:#}");

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--check"]);
    assert_eq!(code, 1, "{stdout}{stderr}");
}

/// Only a failure is skipped. A superseded record whose copy still holds
/// the original bytes (the install has not caught up with the lock) is
/// patched as it always was: the skip never leaves a copy unpatched that
/// `apply` could patch.
#[test]
fn a_superseded_record_over_an_original_copy_is_still_applied() {
    let tmp = tempfile::tempdir().unwrap();
    let file = hosted_gem_project(tmp.path(), WIRED_UUID, GEM_PRISTINE);

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v:#}\n{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{v:#}");
    assert_eq!(std::fs::read(&file).unwrap(), gem_a_patched());
}

/// A global run reads no project lockfile: the record keeps its failure.
#[test]
fn a_global_run_asks_no_lockfile() {
    let tmp = tempfile::tempdir().unwrap();
    hosted_gem_project(tmp.path(), WIRED_UUID, &gem_b_patched());
    let home = tmp.path().join("vendor/bundle/ruby/3.4.0");

    let (code, stdout, stderr) = run_gem(
        tmp.path(),
        &["apply", "--offline", "--ecosystems", "gem", "-g", "--json"],
        &[("GEM_HOME", home.to_str().unwrap())],
    );
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{stdout}{stderr}");
}

/// A gem copy that lacks the patch's file is not the superseding patch's
/// build: `apply` fails it as before, and so does `apply --check`.
#[test]
fn a_superseded_gem_copy_without_the_patched_file_still_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let file = hosted_gem_project(tmp.path(), WIRED_UUID, &gem_b_patched());
    std::fs::remove_file(&file).unwrap();
    std::fs::write(file.with_file_name("other.rb"), b"# another file\n").unwrap();

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--json"]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{stdout}");
    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--check", "--json"]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{stdout}");
}

/// A gem copy whose one file differs but which lacks another file of the
/// record is not the superseding patch's build either: a patched file is
/// missing, and both commands still fail.
#[test]
fn a_superseded_gem_copy_that_lacks_one_file_of_two_still_fails() {
    let tmp = tempfile::tempdir().unwrap();
    hosted_gem_project(tmp.path(), WIRED_UUID, &gem_b_patched());
    let patched = gem_a_patched();
    let mut files = one_file("lib/rack.rb", GEM_PRISTINE, &patched);
    files["lib/rack/extra.rb"] = one_file("x", b"# extra\n", b"# extra, patched\n")["x"].clone();
    write_manifest(
        tmp.path(),
        json!({ GEM_QUALIFIED_PURL: patch_record(RECORD_UUID, files) }),
    );
    stage_blob(
        tmp.path(),
        &git_sha256(b"# extra, patched\n"),
        b"# extra, patched\n",
    );

    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--json"]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{stdout}");
    let (code, stdout, stderr) = run_gem_apply(tmp.path(), &["--check", "--json"]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{stdout}");
}

const NPM_NAME: &str = "left-pad";
const NPM_PURL: &str = "pkg:npm/left-pad@1.3.0";
const NPM_ORIGINAL: &[u8] = b"module.exports = 'original';\n";
const NPM_A_PATCHED: &[u8] = b"module.exports = 'patched by A';\n";
const NPM_B_PATCHED: &[u8] = b"module.exports = 'patched by B';\n";

/// The npm twin, which fails through another path (an unqualified record
/// whose file is a hash mismatch): the lock pins patch `wired`, the
/// manifest holds record A and `node_modules` holds `installed`.
fn hosted_npm_project(root: &Path, wired: &str, installed: &[u8]) -> PathBuf {
    std::fs::write(
        root.join("package.json"),
        format!(
            r#"{{ "name": "consumer", "version": "0.0.0", "dependencies": {{ "{NPM_NAME}": "1.3.0" }} }}"#
        ),
    )
    .unwrap();
    let index = install_npm_pkg(root, NPM_NAME, "1.3.0", Some(installed));
    let lock = json!({
        "name": "consumer",
        "version": "0.0.0",
        "lockfileVersion": 3,
        "requires": true,
        "packages": {
            "": { "name": "consumer", "version": "0.0.0", "dependencies": { NPM_NAME: "1.3.0" } },
            format!("node_modules/{NPM_NAME}"): {
                "version": "1.3.0",
                "resolved": format!(
                    "https://patch.socket.dev/patch/npm/{NPM_NAME}/1.3.0/{TOKEN}/{wired}/{NPM_NAME}-1.3.0.tgz"
                ),
                "integrity": "sha512-PATCHEDpatchedPATCHEDpatched0123456789=="
            }
        }
    });
    std::fs::write(
        root.join("package-lock.json"),
        format!("{}\n", serde_json::to_string_pretty(&lock).unwrap()),
    )
    .unwrap();
    write_manifest(
        root,
        json!({
            NPM_PURL: patch_record(
                RECORD_UUID,
                one_file("package/index.js", NPM_ORIGINAL, NPM_A_PATCHED),
            )
        }),
    );
    stage_blob(root, &git_sha256(NPM_A_PATCHED), NPM_A_PATCHED);
    index
}

fn run_npm_apply(cwd: &Path, extra: &[&str]) -> (i32, String, String) {
    let mut argv = vec!["--offline", "--ecosystems", "npm"];
    argv.extend_from_slice(extra);
    run_apply(cwd, &argv, &[])
}

/// npm: the same skip for a record with no release variants.
#[test]
fn apply_skips_an_npm_record_the_lockfile_wired_patch_superseded() {
    let tmp = tempfile::tempdir().unwrap();
    let file = hosted_npm_project(tmp.path(), WIRED_UUID, NPM_B_PATCHED);

    let (code, stdout, stderr) = run_npm_apply(tmp.path(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_envelope_invariants(&v, "apply");
    assert_eq!(code, 0, "{v:#}\n{stderr}");
    assert!(failed_events(&v).is_empty(), "{v:#}");
    let event = superseded_event(&v, NPM_PURL);
    assert!(
        event["reason"]
            .as_str()
            .unwrap_or_default()
            .contains(WIRED_UUID),
        "{event:#}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), NPM_B_PATCHED);

    let (code, stdout, stderr) = run_npm_apply(tmp.path(), &["--check"]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 patch superseded, skipped"), "{out}");
}

/// npm controls: an edited copy of the record the lock wires itself still
/// fails, and so does an edited copy under a lock with no hosted pin.
#[test]
fn an_edited_npm_copy_no_other_patch_explains_still_fails() {
    let tmp = tempfile::tempdir().unwrap();
    hosted_npm_project(tmp.path(), RECORD_UUID, NPM_B_PATCHED);
    let (code, stdout, stderr) = run_npm_apply(tmp.path(), &["--json"]);
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{stdout}");

    let plain = tempfile::tempdir().unwrap();
    hosted_npm_project(plain.path(), WIRED_UUID, NPM_B_PATCHED);
    std::fs::remove_file(plain.path().join("package-lock.json")).unwrap();
    let (code, stdout, stderr) = run_npm_apply(plain.path(), &["--json"]);
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert!(!stdout.contains(SUPERSEDED), "{stdout}");
    let (code, stdout, stderr) = run_npm_apply(plain.path(), &["--check"]);
    assert_eq!(code, 1, "{stdout}{stderr}");
}

const NPM_OTHER: &[u8] = b"exports.helper = 1;\n";
const NPM_OTHER_A: &[u8] = b"exports.helper = 2;\n";

/// Record A patches two files and patch B changed only one of them: the
/// copy holds one file at A's original bytes and one with B's content.
/// `apply` and `apply --check` agree that it is B's build, whichever file
/// they read first.
#[test]
fn a_build_that_differs_in_one_file_of_two_is_skipped_by_both() {
    let tmp = tempfile::tempdir().unwrap();
    let index = hosted_npm_project(tmp.path(), WIRED_UUID, NPM_B_PATCHED);
    let helper = index.with_file_name("helper.js");
    std::fs::write(&helper, NPM_OTHER).unwrap();
    let mut files = one_file("package/index.js", NPM_ORIGINAL, NPM_A_PATCHED);
    files["package/helper.js"] = one_file("x", NPM_OTHER, NPM_OTHER_A)["x"].clone();
    write_manifest(
        tmp.path(),
        json!({ NPM_PURL: patch_record(RECORD_UUID, files) }),
    );
    stage_blob(tmp.path(), &git_sha256(NPM_OTHER_A), NPM_OTHER_A);

    for _ in 0..4 {
        let (code, stdout, stderr) = run_npm_apply(tmp.path(), &["--json"]);
        let v = parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{v:#}\n{stderr}");
        superseded_event(&v, NPM_PURL);
        let (code, stdout, stderr) = run_npm_apply(tmp.path(), &["--check"]);
        assert_eq!(code, 0, "{stdout}{stderr}");
    }
    assert_eq!(std::fs::read(&index).unwrap(), NPM_B_PATCHED);
    assert_eq!(
        std::fs::read(&helper).unwrap(),
        NPM_OTHER,
        "nothing is written"
    );
}

/// Two copies of the package: one holds B's build, a nested one still
/// holds the original bytes. The check must not call that in sync, since
/// `apply` patches the nested copy; after it, the record is applied (its
/// skip on the other copy gives way) and the check passes.
#[test]
fn an_original_copy_beside_a_superseded_one_is_drift_until_applied() {
    let tmp = tempfile::tempdir().unwrap();
    let top = hosted_npm_project(tmp.path(), WIRED_UUID, NPM_B_PATCHED);
    let nested_root = tmp.path().join("node_modules/consumer-dep");
    std::fs::create_dir_all(&nested_root).unwrap();
    std::fs::write(
        nested_root.join("package.json"),
        r#"{ "name": "consumer-dep", "version": "1.0.0" }"#,
    )
    .unwrap();
    let nested = install_npm_pkg(&nested_root, NPM_NAME, "1.3.0", Some(NPM_ORIGINAL));

    let (code, stdout, stderr) = run_npm_apply(tmp.path(), &["--check", "--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 1, "the nested copy is unpatched: {v:#}\n{stderr}");
    assert_eq!(failed_events(&v).len(), 1, "{v:#}");
    assert!(
        !stdout.contains(SUPERSEDED),
        "the drift is the record's outcome: {v:#}"
    );
    assert_eq!(failed_events(&v)[0]["errorCode"], "not_applied", "{v:#}");

    let (code, stdout, stderr) = run_npm_apply(tmp.path(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v:#}\n{stderr}");
    assert!(
        events(&v)
            .iter()
            .any(|e| e["action"] == "applied" && e["purl"] == NPM_PURL),
        "{v:#}"
    );
    assert!(
        !stdout.contains(SUPERSEDED),
        "the applied event is the record's outcome: {v:#}"
    );
    assert_eq!(std::fs::read(&nested).unwrap(), NPM_A_PATCHED);
    assert_eq!(std::fs::read(&top).unwrap(), NPM_B_PATCHED);

    let (code, stdout, stderr) = run_npm_apply(tmp.path(), &["--check"]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 patch checked"), "{out}");
    assert!(!out.contains("superseded, skipped"), "{out}");
}
