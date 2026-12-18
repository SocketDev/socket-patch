//! A gem installed as its `ruby` build, under a manifest that holds a
//! record per build of the fix (#2545).
//!
//! A `PLATFORMS ruby` lock, `force_ruby_platform`, or a gem with no
//! precompiled build for the machine installs the source gem. The builds
//! of one version pack the same Ruby sources, so a Ruby file a fix
//! changes has the same original bytes in every record, and the copy
//! used to be matched to all of them: `apply` wrote whichever record came
//! first, `apply --check` counted every record, and `vex` attested
//! platform gems that are neither installed nor in the lock.
//!
//! Behaviors pinned (all offline, the real binary over a synthetic
//! `vendor/bundle` tree whose copies have their gemspecs):
//!   * a `ruby`-platform copy takes the `?platform=ruby` record alone,
//!     and the platform records beside it are not installed;
//!   * that holds when each record's patched file differs, so the bytes
//!     written are the `ruby` record's, every run;
//!   * `apply --check`, `vex` and `rollback` read the same one record;
//!   * a copy that already holds a platform record's patch is left as it
//!     is (no matching variant) and can still be rolled back;
//!   * an unqualified record beside the `?platform=ruby` one is the
//!     `ruby` build's too, and a stale one for other bytes changes
//!     nothing: the platform records stay out either way;
//!   * with no `ruby` record in the manifest, a platform record that
//!     lists Ruby files alone is still not applied: it names another
//!     platform's gem;
//!   * a copy with no gemspec says nothing of its build, and is matched
//!     by content as before.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::apply_fixture::{patch_record, run_gem, run_gem_apply, stage_blob, write_manifest};
use crate::common::envelope::{
    assert_envelope_invariants, event_purls, has_event, parse_json_envelope,
};
use crate::common::git_sha256;
use crate::gem_patch_update_qualified::install_copy;

const BASE: &str = "pkg:gem/ffi@1.17.2";
const SHARED: &str = "lib/ffi.rb";
const PRISTINE: &[u8] = b"module FFI; end\n";
const PLATFORMS: [&str; 3] = ["aarch64-linux-gnu", "arm64-darwin", "x86_64-linux-gnu"];

fn purl(platform: &str) -> String {
    format!("{BASE}?platform={platform}")
}

/// The patched file of the record for `platform`: the same in every
/// build, or marked with the build when `per_build`.
fn patched(platform: &str, per_build: bool) -> Vec<u8> {
    let mark = if per_build { platform } else { "every build" };
    [PRISTINE, format!("# SOCKET-PATCH {mark}\n").as_bytes()].concat()
}

/// A manifest with one record per platform of `platforms`, each with its
/// own patch UUID, replacing the shared Ruby file.
fn write_records(root: &Path, platforms: &[&str], per_build: bool) {
    let mut patches = serde_json::Map::new();
    for (n, platform) in platforms.iter().enumerate() {
        let after = patched(platform, per_build);
        stage_blob(root, &git_sha256(&after), &after);
        stage_blob(root, &git_sha256(PRISTINE), PRISTINE);
        let mut record = patch_record(
            &format!("2545254{n}-2545-4545-8545-254525452545"),
            json!({ SHARED: {
                "beforeHash": git_sha256(PRISTINE),
                "afterHash": git_sha256(&after),
            }}),
        );
        record["vulnerabilities"] = json!({ "GHSA-aaaa-bbbb-cccc": {
            "cves": ["CVE-2026-2545"], "summary": "synthetic",
            "severity": "high", "description": "synthetic"
        }});
        patches.insert(purl(platform), record);
    }
    write_manifest(root, Value::Object(patches));
}

/// Add the unqualified record (`pkg:gem/ffi@1.17.2`) to the manifest: the
/// shared Ruby file from `before` to the `ruby` record's same-in-every-
/// build patched bytes.
fn add_unqualified_record(root: &Path, before: &[u8]) {
    let path = root.join(".socket/manifest.json");
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let after = patched("ruby", false);
    stage_blob(root, &git_sha256(&after), &after);
    stage_blob(root, &git_sha256(before), before);
    manifest["patches"][BASE] = patch_record(
        "25452549-2545-4545-8545-254525452545",
        json!({ SHARED: {
            "beforeHash": git_sha256(before),
            "afterHash": git_sha256(&after),
        }}),
    );
    std::fs::write(&path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
}

/// The `ruby` build of ffi 1.17.2, with its gemspec.
fn ruby_copy(root: &Path) -> PathBuf {
    install_copy(root, "ffi", "ffi-1.17.2", PRISTINE, true)
}

fn every_record() -> Vec<&'static str> {
    let mut all = PLATFORMS.to_vec();
    all.push("ruby");
    all
}

/// The run applied the `ruby` record alone and skipped each platform
/// record as not installed.
fn assert_ruby_alone(stdout: &str) {
    let v = parse_json_envelope(stdout);
    assert_envelope_invariants(&v, "apply");
    assert_eq!(v["status"], "success", "{v:#}");
    assert_eq!(event_purls(&v, "applied"), [purl("ruby")], "{v:#}");
    for platform in PLATFORMS {
        assert!(
            has_event(&v, "skipped", "package_not_installed", &purl(platform)),
            "{platform}: {v:#}"
        );
    }
}

/// A Ruby-only fix: the patched file is the same in every build.
#[test]
fn ruby_copy_takes_the_ruby_record_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = ruby_copy(root);
    write_records(root, &every_record(), false);

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}");
    assert_ruby_alone(&stdout);
    assert_eq!(std::fs::read(&file).unwrap(), patched("ruby", false));

    // The second run finds that one patch in place.
    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert!(event_purls(&v, "applied").is_empty(), "{v:#}");
    assert_eq!(
        event_purls(&v, "skipped")
            .iter()
            .filter(|p| has_event(&v, "skipped", "already_patched", p))
            .collect::<Vec<_>>(),
        [&purl("ruby")],
        "{v:#}"
    );
}

/// Each build's patched file differs: the bytes written are the `ruby`
/// record's, whichever order the records are read in.
#[test]
fn ruby_copy_gets_the_ruby_records_bytes() {
    for _ in 0..4 {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let file = ruby_copy(root);
        write_records(root, &every_record(), true);

        let (code, stdout, _) = run_gem_apply(root, &["--json"]);
        assert_eq!(code, 0, "stdout={stdout}");
        assert_ruby_alone(&stdout);
        assert_eq!(std::fs::read(&file).unwrap(), patched("ruby", true));
    }
}

/// `apply --check`, `vex` and `rollback` read the one record `apply`
/// wrote.
#[test]
fn check_vex_and_rollback_read_the_ruby_record_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = ruby_copy(root);
    write_records(root, &every_record(), false);
    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}");

    let check = ["apply", "--check", "--offline", "--ecosystems", "gem"];
    let (code, stdout, stderr) = run_gem(root, &check, &[]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 patch checked"), "{out}");
    assert!(!out.contains("4 patches checked"), "{out}");

    let vex = [
        "vex",
        "--offline",
        "--ecosystems",
        "gem",
        "--product",
        "pkg:generic/app@1",
        "--output",
        "vex.json",
    ];
    let (code, stdout, stderr) = run_gem(root, &vex, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let doc = std::fs::read_to_string(root.join("vex.json")).unwrap();
    assert!(doc.contains("pkg:gem/ffi@1.17.2"), "{doc}");
    for platform in PLATFORMS {
        // Neither the `?platform=` purl nor the platform gem's version.
        assert!(!doc.contains(platform), "{platform} is attested: {doc}");
    }
    let doc: Value = serde_json::from_str(&doc).unwrap();
    assert_eq!(doc["statements"].as_array().unwrap().len(), 1, "{doc:#}");

    let rollback = [
        "rollback",
        "--yes",
        "--offline",
        "--ecosystems",
        "gem",
        "--json",
    ];
    let (code, stdout, _) = run_gem(root, &rollback, &[]);
    assert_eq!(code, 0, "stdout={stdout}");
    assert_eq!(std::fs::read(&file).unwrap(), PRISTINE);
    let v = parse_json_envelope(&stdout);
    assert_eq!(event_purls(&v, "rolledBack"), [purl("ruby")], "{v:#}");
}

/// A copy an earlier release patched with a platform record's bytes
/// (each build's patched file differs). That record names a platform the
/// gemspec says the copy is not, so it is not the copy's
/// (`record_is_of_another_platform`), and the copy's own `ruby` record is
/// for other bytes: `apply` leaves the file as it is and reports no
/// matching variant, and `rollback` still restores the copy, since the
/// other platform's record wrote its file there.
#[test]
fn copy_holding_a_platform_records_patch_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let held = patched("x86_64-linux-gnu", true);
    let file = install_copy(root, "ffi", "ffi-1.17.2", &held, true);
    write_records(root, &every_record(), true);

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 1, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert_envelope_invariants(&v, "apply");
    assert!(event_purls(&v, "applied").is_empty(), "{v:#}");
    assert!(
        has_event(&v, "failed", "no_matching_variant", BASE),
        "{v:#}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), held);

    let rollback = [
        "rollback",
        "--yes",
        "--offline",
        "--ecosystems",
        "gem",
        "--json",
    ];
    let (code, stdout, _) = run_gem(root, &rollback, &[]);
    assert_eq!(code, 0, "stdout={stdout}");
    assert_eq!(std::fs::read(&file).unwrap(), PRISTINE);
}

/// A manifest that holds an unqualified record beside `?platform=ruby`
/// (both are the `ruby` build's): the copy takes those, and still none of
/// the platform records.
#[test]
fn unqualified_record_beside_the_ruby_one_keeps_platform_records_out() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = ruby_copy(root);
    write_records(root, &every_record(), false);
    add_unqualified_record(root, PRISTINE);

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert_envelope_invariants(&v, "apply");
    assert_eq!(v["status"], "success", "{v:#}");
    assert_eq!(std::fs::read(&file).unwrap(), patched("ruby", false));
    for platform in PLATFORMS {
        assert!(
            has_event(&v, "skipped", "package_not_installed", &purl(platform)),
            "{platform}: {v:#}"
        );
    }
}

/// The same manifest when the unqualified record is for other bytes (a
/// stale record of another release of the fix): `apply` asks the records
/// that match the copy, as `apply --check`, `vex` and `rollback` do, so
/// the `?platform=ruby` record is still the copy's only one.
#[test]
fn unqualified_record_for_other_bytes_does_not_let_platform_records_in() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = ruby_copy(root);
    write_records(root, &every_record(), true);
    add_unqualified_record(root, b"module FFI; OTHER = 1; end\n");

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(std::fs::read(&file).unwrap(), patched("ruby", true));
    assert_eq!(code, 0, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert_eq!(event_purls(&v, "applied"), [purl("ruby")], "{v:#}");
    for platform in PLATFORMS {
        assert!(
            has_event(&v, "skipped", "package_not_installed", &purl(platform)),
            "{platform}: {v:#}"
        );
    }
}

/// With no `ruby` record, a platform record that lists Ruby files alone
/// is still another platform's gem's: it is not applied to this copy,
/// and `apply` says the manifest holds no patch of the copy's build.
#[test]
fn platform_records_alone_are_not_applied_to_a_ruby_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = ruby_copy(root);
    write_records(root, &["arm64-darwin"], false);

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 1, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert!(event_purls(&v, "applied").is_empty(), "{v:#}");
    assert!(
        has_event(&v, "failed", "no_matching_variant", BASE),
        "{v:#}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), PRISTINE);
}

/// A copy with no gemspec does not say which build it is: every record
/// whose file matches is still its, and the file ends up patched.
#[test]
fn copy_without_a_gemspec_is_matched_by_content() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = install_copy(root, "ffi", "ffi-1.17.2", PRISTINE, false);
    write_records(root, &every_record(), false);

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert_eq!(v["status"], "success", "{v:#}");
    assert_eq!(std::fs::read(&file).unwrap(), patched("ruby", false));
    for platform in PLATFORMS {
        assert!(
            !has_event(&v, "skipped", "package_not_installed", &purl(platform)),
            "{platform}: {v:#}"
        );
    }
}
