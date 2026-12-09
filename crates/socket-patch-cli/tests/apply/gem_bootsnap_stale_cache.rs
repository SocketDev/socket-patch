//! #2553: an agent-mode gem patch that adds a file, in a project whose
//! bootsnap lists a gem's files once.
//!
//! bootsnap 1.17.0 and older raise `LoadError` outside development mode
//! for a file its load path cache does not list, so an app that boots
//! over a cache from before the patch does not boot. `apply` removes the
//! stale cache (bootsnap writes it again) and says so in a
//! `gem_bootsnap_cache_stale` run warning.

use std::path::{Path, PathBuf};

use serde_json::json;

use super::apply_fixture::{
    hashed_file, install_gem, patch_record, run_gem, stage_blob, write_manifest,
};
use crate::common::git_sha256;

const CODE: &str = "gem_bootsnap_cache_stale";
const PURL: &str = "pkg:gem/multi_json@1.15.0";
const PRISTINE: &[u8] = b"module MultiJson\nend\n";
const PATCHED: &[u8] = b"require 'multi_json/socket_guard'\nmodule MultiJson\nend\n";
const GUARD: &[u8] = b"module MultiJson\n  SOCKET_GUARD = true\nend\n";

/// A Bundler project with `multi_json` 1.15.0 in `vendor/bundle`, a lock
/// holding `bootsnap` (when given), a load path cache where
/// `bootsnap/setup` puts it, and a staged patch of `lib/multi_json.rb`
/// that, with `adds_file`, also adds `lib/multi_json/socket_guard.rb`.
/// Returns the cache file.
fn build_project(root: &Path, bootsnap: Option<&str>, adds_file: bool) -> PathBuf {
    build_project_keyed(root, bootsnap, adds_file, "")
}

/// [`build_project`] with `prefix` before each patch file key (`package/`
/// is how the patch service writes them).
fn build_project_keyed(
    root: &Path,
    bootsnap: Option<&str>,
    adds_file: bool,
    prefix: &str,
) -> PathBuf {
    std::fs::write(
        root.join("Gemfile"),
        b"source 'https://rubygems.org'\ngem 'multi_json', '1.15.0'\n",
    )
    .unwrap();
    let (bootsnap_specs, bootsnap_dep) = match bootsnap {
        Some(version) => (
            format!("    bootsnap ({version})\n      msgpack (~> 1.2)\n    msgpack (1.7.2)\n"),
            format!("  bootsnap (= {version})\n"),
        ),
        None => Default::default(),
    };
    std::fs::write(
        root.join("Gemfile.lock"),
        format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n{bootsnap_specs}    \
             multi_json (1.15.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n{bootsnap_dep}  \
             multi_json (= 1.15.0)\n\nBUNDLED WITH\n   2.5.22\n"
        ),
    )
    .unwrap();

    install_gem(root, "multi_json-1.15.0", "lib/multi_json.rb", PRISTINE);
    let mut files = hashed_file(
        &format!("{prefix}lib/multi_json.rb"),
        &git_sha256(PRISTINE),
        &git_sha256(PATCHED),
    );
    stage_blob(root, &git_sha256(PRISTINE), PRISTINE);
    if adds_file {
        files[format!("{prefix}lib/multi_json/socket_guard.rb")] =
            json!({ "beforeHash": "", "afterHash": git_sha256(GUARD) });
    }
    write_manifest(
        root,
        json!({ PURL: patch_record("636f6e66-6967-4761-8264-000000002553", files) }),
    );
    stage_blob(root, &git_sha256(PATCHED), PATCHED);
    stage_blob(root, &git_sha256(GUARD), GUARD);

    let cache_dir = root.join("tmp").join("cache").join("bootsnap");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let cache = cache_dir.join("load-path-cache");
    std::fs::write(&cache, b"written before the patch").unwrap();
    cache
}

/// `apply --offline --ecosystems gem <extra>` with no `gem` binary on
/// PATH and the app config dir pinned to the project's own `.bundle/`,
/// so no ambient Bundler state is read.
fn apply(root: &Path, extra: &[&str]) -> (i32, String, String) {
    let empty_path = root.join("empty-bin");
    std::fs::create_dir_all(&empty_path).unwrap();
    let app_config = root.join(".bundle");
    let cwd = root.display().to_string();
    let mut argv = vec!["apply", "--offline", "--ecosystems", "gem"];
    argv.extend_from_slice(extra);
    argv.extend(["--cwd", cwd.as_str()]);
    run_gem(
        Path::new("."),
        &argv,
        &[
            ("PATH", empty_path.to_str().unwrap()),
            ("BUNDLE_APP_CONFIG", app_config.to_str().unwrap()),
            ("BOOTSNAP_CACHE_DIR", ""),
        ],
    )
}

fn apply_json(root: &Path, extra: &[&str]) -> serde_json::Value {
    let mut argv = vec!["--json"];
    argv.extend_from_slice(extra);
    let (code, stdout, stderr) = apply(root, &argv);
    let env: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("apply must emit JSON: {e}; stdout={stdout}"));
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    env
}

fn stale_cache_warning(env: &serde_json::Value) -> Option<String> {
    env.get("warnings")?
        .as_array()?
        .iter()
        .find(|w| w.get("code").and_then(|c| c.as_str()) == Some(CODE))
        .and_then(|w| w.get("detail")?.as_str().map(str::to_string))
}

fn guard_file(root: &Path) -> PathBuf {
    root.join("vendor/bundle/ruby/3.4.0/gems/multi_json-1.15.0/lib/multi_json/socket_guard.rb")
}

#[test]
fn apply_removes_the_stale_cache_of_an_old_bootsnap_and_warns() {
    for version in ["1.9.4", "1.16.0", "1.17.0"] {
        let tmp = tempfile::tempdir().unwrap();
        let cache = build_project(tmp.path(), Some(version), true);
        let env = apply_json(tmp.path(), &[]);
        assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
        assert_eq!(std::fs::read(guard_file(tmp.path())).unwrap(), GUARD);
        assert!(
            !cache.exists(),
            "bootsnap {version}: the cache from before the patch must go"
        );
        let detail = stale_cache_warning(&env)
            .unwrap_or_else(|| panic!("warnings[] must carry {CODE}.\nenvelope: {env}"));
        assert!(
            detail.contains(&format!("bootsnap {version}")),
            "detail names the locked release: {detail}"
        );
        assert!(
            detail.contains(&cache.display().to_string()),
            "detail names the removed cache: {detail}"
        );
        assert!(
            detail.contains("1.17.1 or later"),
            "detail names the other way out: {detail}"
        );

        // The files hold the patch now: a second run writes nothing, and
        // has nothing to say about a cache bootsnap wrote since.
        std::fs::write(&cache, b"written after the patch").unwrap();
        let again = apply_json(tmp.path(), &[]);
        assert_eq!(stale_cache_warning(&again), None, "envelope: {again}");
        assert!(cache.exists(), "a cache from after the patch stays");
    }
}

/// Human path: one stderr line. `--silent` prints nothing and still
/// removes the cache.
#[test]
fn apply_prints_the_warning_once_and_silent_still_removes_the_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = build_project(tmp.path(), Some("1.16.0"), true);
    let (code, _out, stderr) = apply(tmp.path(), &[]);
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert_eq!(
        stderr
            .matches("Warning: A gem patch added a file to an installed gem")
            .count(),
        1,
        "stderr:\n{stderr}"
    );
    assert!(!cache.exists());

    let tmp = tempfile::tempdir().unwrap();
    let cache = build_project(tmp.path(), Some("1.16.0"), true);
    let (code, _out, stderr) = apply(tmp.path(), &["--silent"]);
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert!(!stderr.contains("bootsnap"), "stderr:\n{stderr}");
    assert!(!cache.exists());
}

/// bootsnap 1.17.1 and later hand a feature the cache does not hold to
/// Ruby's own `require`; a project without bootsnap has no such cache to
/// trust. Neither loses a file or hears a warning.
#[test]
fn apply_leaves_the_cache_of_a_bootsnap_that_falls_back() {
    for bootsnap in [Some("1.17.1"), Some("1.26.2"), None] {
        let tmp = tempfile::tempdir().unwrap();
        let cache = build_project(tmp.path(), bootsnap, true);
        let env = apply_json(tmp.path(), &[]);
        assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
        assert_eq!(stale_cache_warning(&env), None, "envelope: {env}");
        assert!(cache.exists(), "{bootsnap:?}: the cache is left alone");
    }
}

/// A patch that only changes files leaves bootsnap's list of the gem
/// complete, and a dry run writes nothing.
#[test]
fn apply_leaves_the_cache_when_no_file_is_added() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = build_project(tmp.path(), Some("1.16.0"), false);
    let env = apply_json(tmp.path(), &[]);
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(stale_cache_warning(&env), None, "envelope: {env}");
    assert!(cache.exists());

    let tmp = tempfile::tempdir().unwrap();
    let cache = build_project(tmp.path(), Some("1.16.0"), true);
    let env = apply_json(tmp.path(), &["--dry-run"]);
    assert_eq!(stale_cache_warning(&env), None, "envelope: {env}");
    assert!(cache.exists(), "a dry run removes nothing");
    assert!(!guard_file(tmp.path()).exists());
}

/// A cache from before the patch that is there on a later run (a CI job
/// restored `tmp/cache`, a release without this fix applied the patch):
/// the run writes nothing, and still removes a cache older than the file
/// the patch added.
#[test]
fn a_later_apply_removes_a_cache_older_than_the_added_file() {
    for prefix in ["", "package/"] {
        later_apply_removes_an_older_cache(prefix);
    }
}

fn later_apply_removes_an_older_cache(prefix: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let cache = build_project_keyed(tmp.path(), Some("1.16.0"), true, prefix);
    let env = apply_json(tmp.path(), &[]);
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert!(!cache.exists());

    std::fs::write(&cache, b"restored").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&cache)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(86_400))
        .unwrap();
    let env = apply_json(tmp.path(), &[]);
    assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
    assert!(!cache.exists(), "the restored cache must go");
    let detail = stale_cache_warning(&env)
        .unwrap_or_else(|| panic!("warnings[] must carry {CODE}.\nenvelope: {env}"));
    assert!(
        detail.contains(&cache.display().to_string()),
        "detail names the removed cache: {detail}"
    );
}
