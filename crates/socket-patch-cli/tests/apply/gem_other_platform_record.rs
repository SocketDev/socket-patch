//! A manifest written on one platform build of a precompiled gem, applied
//! on a machine that installs another build (#2520).
//!
//! A developer on macOS runs `scan --mode agent` and commits `.socket/`;
//! the manifest holds the record of the `arm64-darwin` gem. CI on Linux
//! installs the `x86_64-linux` gem and runs `socket-patch apply`. The two
//! builds pack the same Ruby and C sources, so the file a record is
//! matched by is the same in both, and the darwin record used to be taken
//! for the Linux copy's: `apply` then failed on the first binary
//! (`nokogiri.bundle - File not found`, or `File hash does not match
//! expected value` for a musl record on a glibc copy), and `apply --check`
//! offered `socket-patch apply` as the remedy.
//!
//! Behaviors pinned (all offline, the real binary over a synthetic
//! `vendor/bundle` tree whose copies have their gemspecs):
//!   * a record written for another platform than the copy's gemspec
//!     names is never the copy's, so the copy is refused as
//!     `no_matching_variant` with nothing written; the first file only
//!     the other build holds as recorded (a replaced file the copy lacks,
//!     compiled code the copy holds as another build or that the record
//!     adds) is named as the evidence;
//!   * the failure names both builds, the file that tells them apart and
//!     `scan --all-releases`, in place of the engine's "File not found" or
//!     "File hash does not match";
//!   * `apply --check` reports the same drift and does not offer `apply`;
//!   * a record of another build that lists Ruby files alone is refused
//!     all the same (it attests a platform the copy is not), over an
//!     earlier Socket patch and on an edited copy too, with the same
//!     remedy;
//!   * with the copy's own platform's record in the manifest too (what
//!     `scan --all-releases` writes), that record is applied and the
//!     other build's is skipped as not installed.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::apply_fixture::{
    nokogiri_purl, patch_record, run_gem, run_gem_apply, stage_blob, write_manifest,
    NOKOGIRI_LINUX_PRISTINE,
};
use crate::common::envelope::{
    assert_envelope_invariants, event_codes, event_purls, events, has_event, parse_json_envelope,
};
use crate::common::git_sha256;
use crate::gem_patch_update_qualified::install_copy;

const NO_VARIANT: &str = "no_matching_variant";
const NOKOGIRI_BASE: &str = "pkg:gem/nokogiri@1.16.5";
const LINUX_LEAF: &str = "nokogiri-1.16.5-x86_64-linux";
/// The file every build of the release holds with the same bytes.
const SHARED: &str = "lib/nokogiri.rb";
const GLIBC_SO: &[u8] = b"\x7fELF the glibc build of the extension\n";
const MUSL_SO: &[u8] = b"\x7fELF the musl build of the extension\n";
const DARWIN_BUNDLE: &[u8] = b"\xcf\xfa\xed\xfe the darwin build of the extension\n";

fn patched(before: &[u8]) -> Vec<u8> {
    [before, b"# SOCKET-PATCH\n"].concat()
}

/// The record `purl` over `files` (path and original bytes), each patched
/// by [`patched`] with its blob staged.
fn record(
    root: &Path,
    patches: &mut serde_json::Map<String, Value>,
    purl: &str,
    files: &[(&str, &[u8])],
) {
    let mut entries = serde_json::Map::new();
    for (path, before) in files {
        let after = patched(before);
        entries.insert(
            (*path).to_string(),
            json!({ "beforeHash": git_sha256(before), "afterHash": git_sha256(&after) }),
        );
        stage_blob(root, &git_sha256(&after), &after);
    }
    patches.insert(
        purl.to_string(),
        patch_record(
            "25202520-2520-4520-8520-252025202520",
            Value::Object(entries),
        ),
    );
}

/// The Linux CI checkout: the `x86_64-linux` gem with its gemspec, holding
/// the shared Ruby file and the glibc extension for one Ruby. Returns the
/// two files.
fn linux_copy(root: &Path) -> (PathBuf, PathBuf) {
    let ruby = install_copy(root, "nokogiri", LINUX_LEAF, NOKOGIRI_LINUX_PRISTINE, true);
    let so = ruby.parent().unwrap().join("nokogiri/3.4/nokogiri.so");
    std::fs::create_dir_all(so.parent().unwrap()).unwrap();
    std::fs::write(&so, GLIBC_SO).unwrap();
    (ruby, so)
}

/// The manifest a Mac wrote: the `arm64-darwin` record alone, which
/// patches the shared Ruby file and the gem's own `.bundle`.
fn darwin_manifest(root: &Path) {
    let mut patches = serde_json::Map::new();
    record(
        root,
        &mut patches,
        &nokogiri_purl("arm64-darwin"),
        &[
            (SHARED, NOKOGIRI_LINUX_PRISTINE),
            ("lib/nokogiri/3.4/nokogiri.bundle", DARWIN_BUNDLE),
        ],
    );
    write_manifest(root, Value::Object(patches));
}

/// The base's `failed` / `no_matching_variant` text (`apply` words it as
/// `error`, `apply --check` as `reason`).
fn no_variant_text(v: &Value) -> String {
    let event = events(v)
        .iter()
        .find(|e| {
            e["action"] == "failed" && e["errorCode"] == NO_VARIANT && e["purl"] == NOKOGIRI_BASE
        })
        .unwrap_or_else(|| panic!("no failed/{NO_VARIANT} event for the base: {v:#}"));
    event["error"]
        .as_str()
        .or(event["reason"].as_str())
        .unwrap_or_default()
        .to_string()
}

/// The copy was left as installed and refused as another build's, with
/// the remedy and no word of the binary the engine used to trip on.
fn assert_refused_as_another_build(
    code: i32,
    stdout: &str,
    (ruby, so): &(PathBuf, PathBuf),
    recorded: &str,
    telling: &str,
) {
    assert_eq!(code, 1, "the copy must be refused; stdout={stdout}");
    assert_eq!(std::fs::read(ruby).unwrap(), NOKOGIRI_LINUX_PRISTINE);
    assert_eq!(std::fs::read(so).unwrap(), GLIBC_SO);
    let v = parse_json_envelope(stdout);
    assert_envelope_invariants(&v, "apply");
    assert_eq!(v["status"], "partialFailure", "{v:#}");
    assert!(event_purls(&v, "applied").is_empty(), "{v:#}");
    assert_eq!(event_codes(&v), [NO_VARIANT], "{v:#}");
    let text = no_variant_text(&v);
    for needed in [
        recorded,
        "x86_64-linux",
        "--all-releases",
        LINUX_LEAF,
        telling,
    ] {
        assert!(text.contains(needed), "must name {needed:?}: {text}");
    }
    for wrong in [
        "File not found",
        "File hash does not match",
        "edited",
        "pristine",
    ] {
        assert!(!text.contains(wrong), "must not say {wrong:?}: {text}");
    }
}

/// The issue: a Mac-written manifest on a Linux runner.
#[test]
fn darwin_record_on_a_linux_copy_is_refused_as_another_build() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let copy = linux_copy(root);
    darwin_manifest(root);

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_refused_as_another_build(
        code,
        &stdout,
        &copy,
        "arm64-darwin",
        "the copy does not hold lib/nokogiri/3.4/nokogiri.bundle",
    );
}

/// The glibc / musl pair: the record's binary is at the copy's own path,
/// as another build.
#[test]
fn musl_record_on_a_glibc_copy_is_refused_as_another_build() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let copy = linux_copy(root);
    let mut patches = serde_json::Map::new();
    record(
        root,
        &mut patches,
        &nokogiri_purl("x86_64-linux-musl"),
        &[
            (SHARED, NOKOGIRI_LINUX_PRISTINE),
            ("lib/nokogiri/3.4/nokogiri.so", MUSL_SO),
        ],
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_refused_as_another_build(
        code,
        &stdout,
        &copy,
        "x86_64-linux-musl",
        "lib/nokogiri/3.4/nokogiri.so there is another build's",
    );
}

/// A gem built from source (the `ruby` platform gem) under a platform
/// gem's record that brings binaries.
#[test]
fn darwin_record_on_a_source_built_copy_is_refused_as_another_build() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let ruby = install_copy(
        root,
        "nokogiri",
        "nokogiri-1.16.5",
        NOKOGIRI_LINUX_PRISTINE,
        true,
    );
    darwin_manifest(root);

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 1, "stdout={stdout}");
    assert_eq!(std::fs::read(&ruby).unwrap(), NOKOGIRI_LINUX_PRISTINE);
    let v = parse_json_envelope(&stdout);
    assert_eq!(event_codes(&v), [NO_VARIANT], "{v:#}");
    let text = no_variant_text(&v);
    for needed in ["arm64-darwin", "ruby", "--all-releases"] {
        assert!(text.contains(needed), "must name {needed:?}: {text}");
    }
    assert!(!text.contains("File not found"), "{text}");
}

/// The human run: one error with the same text, and the copy counted as
/// failed.
#[test]
fn human_output_names_both_builds_and_the_remedy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    linux_copy(root);
    darwin_manifest(root);

    let (code, stdout, stderr) = run_gem_apply(root, &[]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 1, "{out}");
    assert!(
        stderr.contains(&format!(
            "Failed to patch {NOKOGIRI_BASE}: no matching variant found"
        )),
        "{out}"
    );
    for needed in [
        "arm64-darwin",
        "x86_64-linux",
        "`socket-patch scan --mode agent --all-releases`",
    ] {
        assert!(stderr.contains(needed), "must name {needed:?}: {out}");
    }
    for wrong in ["File not found", "not found on disk: 1", "bundle pristine"] {
        assert!(!out.contains(wrong), "must not say {wrong:?}: {out}");
    }
    assert!(out.contains("1 failed, 0 not found on disk"), "{out}");
}

/// `apply --check` reports the copy as matching no record, names the
/// remedy that works, and does not offer the `apply` that leaves it.
#[test]
fn check_does_not_offer_apply_for_another_builds_record() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    linux_copy(root);
    darwin_manifest(root);

    let argv = ["apply", "--check", "--offline", "--ecosystems", "gem"];
    let (code, stdout, stderr) = run_gem(root, &argv, &[]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("no matching variant found"), "{out}");
    assert!(
        out.contains("`socket-patch scan --mode agent --all-releases`"),
        "{out}"
    );
    for wrong in [
        "Run `socket-patch apply",
        "run `socket-patch apply",
        "bundle pristine",
        "patch not applied",
    ] {
        assert!(!out.contains(wrong), "must not say {wrong:?}: {out}");
    }

    let (code, stdout, _) = run_gem(root, &[&argv[..], &["--json"]].concat(), &[]);
    assert_eq!(code, 1, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert!(has_event(&v, "failed", NO_VARIANT, NOKOGIRI_BASE), "{v:#}");
    assert!(!event_codes(&v).iter().any(|c| c == "not_applied"), "{v:#}");
}

/// A record of another build that lists Ruby files alone is another
/// build's all the same: it attests a platform the copy is not, so it is
/// refused with nothing written.
#[test]
fn ruby_only_record_of_another_build_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ruby, so) = linux_copy(root);
    let purl = nokogiri_purl("arm64-darwin");
    let mut patches = serde_json::Map::new();
    record(
        root,
        &mut patches,
        &purl,
        &[(SHARED, NOKOGIRI_LINUX_PRISTINE)],
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_refused_as_another_build(
        code,
        &stdout,
        &(ruby, so),
        "arm64-darwin",
        "a patch written for one build is never applied to another",
    );
}

/// A Ruby-only record of another build does not reach the mismatch
/// policy: a file that holds an earlier Socket patch is left as it is.
#[test]
fn ruby_only_record_of_another_build_leaves_an_earlier_patch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    // The file the record is matched by already holds this patch; a
    // second file still holds the earlier patch's output.
    let (ruby, _) = linux_copy(root);
    std::fs::write(&ruby, patched(NOKOGIRI_LINUX_PRISTINE)).unwrap();
    let version_before: &[u8] = b"VERSION = '1.16.5'\n";
    let earlier = [version_before, b"# an earlier patch\n"].concat();
    let version = ruby.parent().unwrap().join("nokogiri/version.rb");
    std::fs::write(&version, &earlier).unwrap();
    let purl = nokogiri_purl("arm64-darwin");
    let mut patches = serde_json::Map::new();
    record(
        root,
        &mut patches,
        &purl,
        &[
            (SHARED, NOKOGIRI_LINUX_PRISTINE),
            ("lib/nokogiri/version.rb", version_before),
        ],
    );
    write_manifest(root, Value::Object(patches));
    stage_blob(root, &git_sha256(&earlier), &earlier);

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 1, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert!(event_purls(&v, "applied").is_empty(), "{v:#}");
    assert!(
        !has_event(&v, "skipped", "content_mismatch_overwritten", &purl),
        "{v:#}"
    );
    assert_eq!(event_codes(&v), [NO_VARIANT], "{v:#}");
    assert!(no_variant_text(&v).contains("--all-releases"), "{v:#}");
    assert_eq!(std::fs::read(&version).unwrap(), earlier);
    assert_eq!(
        std::fs::read(&ruby).unwrap(),
        patched(NOKOGIRI_LINUX_PRISTINE)
    );
}

/// An edited copy under a Ruby-only record of another build is refused
/// as another build's: `bundle pristine` would not make the record its
/// own, so the report names the scan that records the copy's own patch.
#[test]
fn edited_copy_under_another_builds_ruby_only_record_is_another_builds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ruby, _) = linux_copy(root);
    let edited = [NOKOGIRI_LINUX_PRISTINE, b"# local tweak\n"].concat();
    std::fs::write(&ruby, &edited).unwrap();
    let mut patches = serde_json::Map::new();
    record(
        root,
        &mut patches,
        &nokogiri_purl("arm64-darwin"),
        &[(SHARED, NOKOGIRI_LINUX_PRISTINE)],
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 1, "stdout={stdout}");
    assert_eq!(std::fs::read(&ruby).unwrap(), edited);
    let text = no_variant_text(&parse_json_envelope(&stdout));
    assert!(text.contains("--all-releases"), "{text}");
    assert!(!text.contains("bundle pristine"), "{text}");
}

/// Compiled code is one build's alone: a binary another build's record
/// ADDS is not written into this build's copy, and the shared file of
/// that record is not patched without it.
#[test]
fn a_binary_another_builds_record_adds_is_not_written() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let copy = linux_copy(root);
    let after = patched(DARWIN_BUNDLE);
    let mut patches = serde_json::Map::new();
    record(
        root,
        &mut patches,
        &nokogiri_purl("arm64-darwin"),
        &[(SHARED, NOKOGIRI_LINUX_PRISTINE)],
    );
    patches["pkg:gem/nokogiri@1.16.5?platform=arm64-darwin"]["files"]
        ["lib/nokogiri/3.5/nokogiri.bundle"] =
        json!({ "beforeHash": "", "afterHash": git_sha256(&after) });
    stage_blob(root, &git_sha256(&after), &after);
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_refused_as_another_build(
        code,
        &stdout,
        &copy,
        "arm64-darwin",
        "the copy does not hold lib/nokogiri/3.5/nokogiri.bundle",
    );
    assert!(!copy.0.parent().unwrap().join("nokogiri/3.5").exists());
}

/// Two builds of the version in one gem home, neither with a record:
/// `apply --check` names both.
#[test]
fn check_names_every_installed_build_without_a_record() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    linux_copy(root);
    install_copy(
        root,
        "nokogiri",
        "nokogiri-1.16.5",
        NOKOGIRI_LINUX_PRISTINE,
        true,
    );
    darwin_manifest(root);

    let argv = ["apply", "--check", "--offline", "--ecosystems", "gem"];
    let (code, stdout, stderr) = run_gem(root, &argv, &[]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("the ruby and x86_64-linux builds of this version"),
        "{out}"
    );
}

/// Another build's record beside a record that is not the copy's for a
/// reason of its own (its file is not in the copy): the copy is still an
/// installed one no record matches, a `no_matching_variant` failure, and
/// no record of it reads as not installed.
#[test]
fn another_builds_record_beside_an_unmatched_one_still_fails_the_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ruby, so) = linux_copy(root);
    let mut patches = serde_json::Map::new();
    record(
        root,
        &mut patches,
        &nokogiri_purl("arm64-darwin"),
        &[
            (SHARED, NOKOGIRI_LINUX_PRISTINE),
            ("lib/nokogiri/3.4/nokogiri.bundle", DARWIN_BUNDLE),
        ],
    );
    record(
        root,
        &mut patches,
        &nokogiri_purl("x86_64-linux"),
        &[("lib/nokogiri/not_in_the_copy.rb", b"x\n")],
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 1, "stdout={stdout}");
    assert_eq!(std::fs::read(&ruby).unwrap(), NOKOGIRI_LINUX_PRISTINE);
    assert_eq!(std::fs::read(&so).unwrap(), GLIBC_SO);
    let v = parse_json_envelope(&stdout);
    assert_envelope_invariants(&v, "apply");
    assert_eq!(event_codes(&v), [NO_VARIANT], "{v:#}");
    let text = no_variant_text(&v);
    for needed in ["arm64-darwin", "x86_64-linux", LINUX_LEAF] {
        assert!(text.contains(needed), "must name {needed:?}: {text}");
    }
    assert!(!text.contains("only"), "{text}");
}

/// What `scan --all-releases` writes: a record per build. The copy takes
/// its own, and the other build's is not installed.
#[test]
fn own_record_beside_another_builds_is_applied_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ruby, so) = linux_copy(root);
    let linux = nokogiri_purl("x86_64-linux");
    let darwin = nokogiri_purl("arm64-darwin");
    let mut patches = serde_json::Map::new();
    record(
        root,
        &mut patches,
        &darwin,
        &[
            (SHARED, NOKOGIRI_LINUX_PRISTINE),
            ("lib/nokogiri/3.4/nokogiri.bundle", DARWIN_BUNDLE),
        ],
    );
    record(
        root,
        &mut patches,
        &linux,
        &[
            (SHARED, NOKOGIRI_LINUX_PRISTINE),
            ("lib/nokogiri/3.4/nokogiri.so", GLIBC_SO),
        ],
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert_eq!(v["status"], "success", "{v:#}");
    assert_eq!(event_purls(&v, "applied"), [linux], "{v:#}");
    assert!(
        has_event(&v, "skipped", "package_not_installed", &darwin),
        "{v:#}"
    );
    assert_eq!(
        std::fs::read(&ruby).unwrap(),
        patched(NOKOGIRI_LINUX_PRISTINE)
    );
    assert_eq!(std::fs::read(&so).unwrap(), patched(GLIBC_SO));
    assert!(!so.with_extension("bundle").exists());
}
