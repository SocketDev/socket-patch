//! Which gem copies agent `apply` writes in the `gem env` homes (the
//! system gems, rvm `@global`, `--user-install`), and how a failure on
//! one of them is reported.
//!
//! `get_gem_paths` appends the `gem env` homes after the project's
//! bundle-path stores, because default gems (json, uri, …) only live
//! there. Whether a copy found in such a home is written follows what
//! Bundler loads for the project (#2313):
//!
//!   * under an explicit Bundler `path` (app config, `BUNDLE_PATH`) or
//!     deployment mode, Bundler installs every other gem into that path
//!     and never loads one from a `gem env` home. A copy there belongs to
//!     other projects on the machine, so `apply` leaves it alone. With no
//!     other copy, a gem the lock lists is not installed yet (the calm
//!     lockfile-only skip), and one a lock that was read does not list is
//!     another project's gem: a skip of its own
//!     (`gem_other_project_copy_skipped`) that names the copy and the
//!     `rollback` that drops the record, never a failure. With no lock
//!     read, nothing says whose the gem is: it stays not installed;
//!   * a default gem (its spec under `specifications/default/`) and
//!     Bundler itself are loaded from the gem home they are installed in
//!     under any path, so they are still written. A bundled gem (rexml,
//!     rake, …) has an ordinary spec and follows the ordinary rule;
//!   * with no explicit path Bundler installs into and loads from the
//!     `gem env` homes, so every copy there is written;
//!   * `rollback` and `remove` still restore a copy there that holds the
//!     patch: an earlier release may have patched it.
//!
//! FAILURE semantics of the copies that are written:
//!
//!   * copies in bundle-path stores are PRIMARY — loud-fail;
//!   * a `gem env` home copy is BEST-EFFORT once at least one bundle-store
//!     copy applied: a variant mismatch or write failure there becomes a
//!     per-copy non-fatal `Skipped` event (`gem_fallback_home_skipped`,
//!     with the path and reason), never a run failure — the copy bundler
//!     actually loads was patched;
//!   * with NO bundle-store copy the home copy IS primary: loud-fail
//!     exactly as plain apply always behaved.
//!
//! Unix-only: the `gem env` home comes from a fake `gem` binary on PATH.

#![cfg(unix)]

use std::path::{Path, PathBuf};

use serde_json::json;

use super::apply_fixture::{
    one_file, patch_record, run_gem, stage_blob, write_manifest, GEM_BASE_PURL as BASE_PURL,
    GEM_QUALIFIED_PURL as QUALIFIED_PURL,
};
use crate::common::git_sha256;

const SKIP_CODE: &str = "gem_fallback_home_skipped";
const OTHER_PROJECT: &str = "gem_other_project_copy_skipped";
const NOT_INSTALLED: &str = "package_not_installed";

const ORIGINAL: &[u8] = b"module Rack\n  VERSION = 'VULNERABLE'\nend\n";
const MARKER: &[u8] = b"# SOCKET-PATCHED-FALLBACK\n";

fn patched_bytes() -> Vec<u8> {
    let mut v = ORIGINAL.to_vec();
    v.extend_from_slice(MARKER);
    v
}

/// Fake `gem` answering `env gemdir` with `home` (and an empty `gempath`
/// failure), so the crawler's `gem env` homes resolve to exactly one.
fn install_fake_gem(bin_dir: &Path, home: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = env ] && [ \"$2\" = gemdir ]; then\n  printf '%s\\n' \"{}\"\n  exit 0\nfi\nexit 1\n",
        home.display()
    );
    let bin = bin_dir.join("gem");
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Stage a gem copy (`<root>/gems/rack-3.1.0/lib/rack.rb` = `bytes`) plus
/// the `specifications/` marker; returns the staged file path.
fn stage_copy(root: &Path, bytes: &[u8]) -> PathBuf {
    let file = root
        .join("gems")
        .join("rack-3.1.0")
        .join("lib")
        .join("rack.rb");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, bytes).unwrap();
    std::fs::create_dir_all(root.join("specifications")).unwrap();
    file
}

/// Where Bundler installs the project's gems.
#[derive(Clone, Copy, PartialEq)]
enum Store {
    /// No `path` setting: Bundler installs into, and loads from, the
    /// `gem env` homes.
    SystemGems,
    /// `BUNDLE_PATH` names a store with nothing installed in it yet (a
    /// fresh clone before `bundle install`).
    ExplicitEmpty,
    /// `BUNDLE_PATH` names a store holding a pristine copy.
    Explicit,
    /// No `path` setting, and the default `vendor/bundle` holds a
    /// pristine copy (a deployment-style install).
    VendorBundle,
}

/// The home copy is an ordinary installed gem, or one of Ruby's default
/// gems (spec under `specifications/default/`).
#[derive(Clone, Copy, PartialEq)]
enum Home {
    Installed,
    DefaultGem,
}

struct Fixture {
    project: tempfile::TempDir,
    store_file: Option<PathBuf>,
    home_file: PathBuf,
    bin_dir: PathBuf,
    /// The `BUNDLE_PATH` the runs export, when the store is explicit.
    bundle_path: Option<PathBuf>,
}

/// Project with a Gemfile; a bundle store per `store`; a `gem env` home
/// copy with `home_bytes`; manifest keyed by `purl`, with the patched and
/// the original blob staged (apply reads the first, rollback the second).
fn build_fixture(store: Store, home: Home, home_bytes: &[u8], purl: &str) -> Fixture {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    std::fs::write(root.join("Gemfile"), b"source 'https://rubygems.org'\n").unwrap();

    let store_root = match store {
        Store::SystemGems => None,
        Store::ExplicitEmpty | Store::Explicit => Some(root.join("bundle-store")),
        Store::VendorBundle => Some(root.join("vendor").join("bundle")),
    };
    let store_file = match store {
        Store::Explicit | Store::VendorBundle => {
            Some(stage_copy(store_root.as_ref().unwrap(), ORIGINAL))
        }
        Store::SystemGems | Store::ExplicitEmpty => None,
    };
    let bundle_path = store_root.filter(|_| store != Store::VendorBundle);

    let home_root = root.join("gem-home");
    let home_file = stage_copy(&home_root, home_bytes);
    if home == Home::DefaultGem {
        let default_specs = home_root.join("specifications").join("default");
        std::fs::create_dir_all(&default_specs).unwrap();
        std::fs::write(default_specs.join("rack-3.1.0.gemspec"), b"").unwrap();
    }

    let bin_dir = root.join("fake-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    install_fake_gem(&bin_dir, &home_root);

    let patched = patched_bytes();
    write_manifest(
        root,
        json!({ purl: patch_record(
            "66616c6c-6261-4b63-8368-6f6d65000000",
            one_file("lib/rack.rb", ORIGINAL, &patched),
        )}),
    );
    stage_blob(root, &git_sha256(&patched), &patched);
    stage_blob(root, &git_sha256(ORIGINAL), ORIGINAL);
    Fixture {
        project,
        store_file,
        home_file,
        bin_dir,
        bundle_path,
    }
}

/// A `Gemfile.lock` that resolves the fixture's gem.
fn write_lock(fx: &Fixture) {
    std::fs::write(
        fx.project.path().join("Gemfile.lock"),
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.0)\n\n\
         PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\nBUNDLED WITH\n   2.5.22\n",
    )
    .unwrap();
}

/// A `Gemfile.lock` of the project that does not list the fixture's gem.
fn write_lock_without_the_gem(fx: &Fixture) {
    std::fs::write(
        fx.project.path().join("Gemfile.lock"),
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    colorize (1.1.0)\n\n\
         PLATFORMS\n  ruby\n\nDEPENDENCIES\n  colorize\n\nBUNDLED WITH\n   2.5.22\n",
    )
    .unwrap();
}

/// Run `<command> --offline --ecosystems gem --cwd <project> <extra>` with
/// the hermetic SOCKET_* env and BUNDLE_* scrubbed, PATH = the fake-gem
/// bin dir only, and BUNDLE_PATH set when the fixture's store is explicit.
fn run_command(fx: &Fixture, command: &[&str], extra: &[&str]) -> (i32, String, String) {
    let cwd = fx.project.path().to_str().unwrap();
    let mut argv = command.to_vec();
    argv.extend_from_slice(&["--offline", "--ecosystems", "gem", "--cwd", cwd]);
    argv.extend_from_slice(extra);
    let bin_dir = fx.bin_dir.to_str().unwrap();
    let mut env = vec![("PATH", bin_dir)];
    if let Some(bundle_path) = &fx.bundle_path {
        env.push(("BUNDLE_PATH", bundle_path.to_str().unwrap()));
    }
    run_gem(Path::new("."), &argv, &env)
}

fn run_apply(fx: &Fixture, extra: &[&str]) -> (i32, String, String) {
    run_command(fx, &["apply"], extra)
}

fn parse_env(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("the run must emit JSON: {e}; stdout={stdout}"))
}

/// The first event with `action` and `errorCode` = `code` (`with_reason`
/// serializes its stable tag as `errorCode`).
fn find_event<'a>(
    env: &'a serde_json::Value,
    action: &str,
    code: &str,
) -> Option<&'a serde_json::Value> {
    env["events"].as_array().and_then(|events| {
        events.iter().find(|e| {
            e["action"] == action && e.get("errorCode").and_then(|c| c.as_str()) == Some(code)
        })
    })
}

fn find_skip_event(env: &serde_json::Value) -> Option<&serde_json::Value> {
    find_event(env, "skipped", SKIP_CODE)
}

/// The skip of a record for another project's gem.
fn find_other_project_skip(env: &serde_json::Value) -> Option<&serde_json::Value> {
    find_event(env, "skipped", OTHER_PROJECT)
}

fn home_dir(fx: &Fixture) -> PathBuf {
    fx.project.path().join("gem-home")
}

/// The keys of the fixture's `.socket/manifest.json`.
fn manifest_purls(fx: &Fixture) -> Vec<String> {
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(fx.project.path().join(".socket").join("manifest.json")).unwrap(),
    )
    .unwrap();
    manifest["patches"]
        .as_object()
        .map(|patches| patches.keys().cloned().collect())
        .unwrap_or_default()
}

// ── Write scope ─────────────────────────────────────────────────────────

/// Explicit path with the gem installed in it, and a same-version copy in
/// the `gem env` home: only the project's copy is written. Bundler never
/// loads the home copy for this project, and other projects may (#2313).
#[test]
fn explicit_path_leaves_the_gem_env_home_copy_alone() {
    let fx = build_fixture(Store::Explicit, Home::Installed, ORIGINAL, QUALIFIED_PURL);

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(
        env["summary"]["applied"], 1,
        "only the project's copy counts.\nenvelope: {env}"
    );
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        patched_bytes(),
        "the project's copy must be patched"
    );
    assert_eq!(
        std::fs::read(&fx.home_file).unwrap(),
        ORIGINAL,
        "the gem env home copy must be left untouched"
    );
    assert!(
        !stdout.contains(&home_dir(&fx).display().to_string()),
        "no event names the home copy: it is not a copy of this project.\nenvelope: {env}"
    );
    assert!(find_skip_event(&env).is_none(), "envelope: {env}");

    // `apply --check` agrees: the tree is in sync.
    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
}

/// `bundle config set --local path vendor/gems` on a machine that exports
/// `BUNDLE_PATH` (a Docker image's `ENV BUNDLE_PATH=/gems`): Bundler reads
/// the app config first and never loads the environment's gem home for
/// this project. Only the copy under the config's path is written and
/// checked; the environment's copy is other projects' (#2531).
#[test]
fn app_config_path_leaves_the_shadowed_env_bundle_path_copy_alone() {
    let fx = build_fixture(Store::Explicit, Home::Installed, ORIGINAL, QUALIFIED_PURL);
    let root = fx.project.path();
    let env_file = fx.store_file.as_ref().unwrap();
    std::fs::create_dir_all(root.join(".bundle")).unwrap();
    std::fs::write(
        root.join(".bundle").join("config"),
        "---\nBUNDLE_PATH: \"vendor/gems\"\n",
    )
    .unwrap();
    let config_file = stage_copy(&root.join("vendor").join("gems"), ORIGINAL);

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(
        std::fs::read(&config_file).unwrap(),
        patched_bytes(),
        "the copy under the app config's path must be patched"
    );
    assert_eq!(
        std::fs::read(env_file).unwrap(),
        ORIGINAL,
        "the copy in the shadowed BUNDLE_PATH home must be left untouched"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
    assert!(
        !stdout.contains(&fx.bundle_path.as_ref().unwrap().display().to_string()),
        "no event names the shadowed home.\nenvelope: {env}"
    );

    // The upstream copy left in the shadowed home does not put the
    // project out of sync.
    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");

    let (code, stdout, stderr) = run_command(&fx, &["rollback"], &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(std::fs::read(&config_file).unwrap(), ORIGINAL);
    assert_eq!(std::fs::read(env_file).unwrap(), ORIGINAL);
}

/// The human render of the same run: one patched package, one summary
/// line, and no line about the home copy.
#[test]
fn explicit_path_human_run_lists_only_the_project_copy() {
    let fx = build_fixture(Store::Explicit, Home::Installed, ORIGINAL, QUALIFIED_PURL);

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains(
            "Summary: 1 of 1 targeted patch applied, 0 already patched, 0 not found on disk"
        ),
        "stdout={stdout}"
    );
    let out = format!("{stdout}{stderr}");
    assert!(
        !out.contains(&home_dir(&fx).display().to_string()),
        "the home copy is not mentioned; output={out}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// Explicit path with nothing installed in it, and a lock that does not
/// list the gem: the copy in the `gem env` home is another project's.
/// Nothing is written, and the record is a skip of its own that names the
/// copy and the `rollback` that drops the record. It is not "not
/// installed", and it does not fail the run.
#[test]
fn explicit_path_with_only_another_projects_copy_is_a_calm_skip() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_without_the_gem(&fx);

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(
        std::fs::read(&fx.home_file).unwrap(),
        ORIGINAL,
        "the gem env home copy must be left untouched"
    );
    assert_eq!(
        env["summary"]["applied"], 0,
        "nothing was applied.\nenvelope: {env}"
    );
    assert!(
        find_event(&env, "skipped", NOT_INSTALLED).is_none(),
        "the gem is installed, elsewhere.\nenvelope: {env}"
    );
    let skip = find_other_project_skip(&env)
        .unwrap_or_else(|| panic!("the copy must be a {OTHER_PROJECT} skip.\nenvelope: {env}"));
    assert_eq!(skip["purl"], QUALIFIED_PURL, "envelope: {env}");
    assert!(find_skip_event(&env).is_none(), "envelope: {env}");
    let reason = skip["reason"].as_str().unwrap_or_default();
    let rollback = format!(
        "socket-patch rollback {BASE_PURL} --cwd {}",
        fx.project.path().display()
    );
    assert!(
        reason.contains(&home_dir(&fx).display().to_string()) && reason.contains(&rollback),
        "the skip must name the copy and the rollback; got: {reason}"
    );

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains(&format!("Warning: {QUALIFIED_PURL}: gem-env home copy at "))
            && stderr.contains("belongs to another project")
            && stderr.contains(&rollback),
        "stderr={stderr}"
    );
    assert!(!stderr.contains("Error:"), "stderr={stderr}");
    assert!(
        stdout.contains(
            "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 not applicable, \
             0 not found on disk"
        ),
        "stdout={stdout}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);

    // `--silent` is errors only, and this is not one.
    let (code, stdout, stderr) = run_apply(&fx, &["--silent"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(format!("{stdout}{stderr}"), "");
}

/// A stale patch beside a record for another project's gem: no record
/// matched a copy the project loads, one is another project's (a skip of
/// its own), and the one left over is for a version of a gem the lock
/// resolves at another version. A run in which nothing matched used to
/// fail on that record: a stale patch does not fail it.
#[test]
fn a_stale_patch_beside_another_projects_copy_does_not_fail_the_run() {
    const STALE: &str = "pkg:gem/colorize@1.0.0";
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    // The lock resolves colorize 1.1.0.
    write_lock_without_the_gem(&fx);
    let manifest_path = fx.project.path().join(".socket").join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    manifest["patches"][STALE] = patch_record(
        "66616c6c-6261-4b63-8368-6f6d65000001",
        one_file("lib/colorize.rb", ORIGINAL, &patched_bytes()),
    );
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert!(
        find_other_project_skip(&env).is_some(),
        "the copy that was found is still its own skip.\nenvelope: {env}"
    );
    let stale = find_event(&env, "skipped", "patch_stale")
        .unwrap_or_else(|| panic!("the record must be a patch_stale skip.\nenvelope: {env}"));
    assert_eq!(stale["purl"], STALE, "envelope: {env}");
    assert!(
        stale["reason"]
            .as_str()
            .is_some_and(|r| r.contains("the project lockfile resolves 1.1.0")),
        "envelope: {env}"
    );
    assert!(
        find_event(&env, "skipped", NOT_INSTALLED).is_none(),
        "envelope: {env}"
    );

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(!stderr.contains("Error:"), "stderr={stderr}");
    assert!(
        stderr.contains("Warning: 1 manifest patch is stale")
            && stderr.contains("  - pkg:gem/colorize@1.0.0 (the project lockfile resolves 1.1.0)"),
        "stderr={stderr}"
    );
}

/// A project with no `Gemfile.lock` (a gem library that commits none):
/// nothing was read that could say the project does not use the gem, so
/// the copy in the `gem env` home is not called another project's and no
/// `rollback` is advised. The gem may be the project's own, not installed
/// in its path yet: it keeps the not-installed result, which fails a run
/// that matched nothing.
#[test]
fn lockless_project_keeps_the_not_installed_result() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    assert!(!fx.project.path().join("Gemfile.lock").exists());

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 1, "envelope: {env}\nstderr:\n{stderr}");
    let skip = find_event(&env, "skipped", NOT_INSTALLED)
        .unwrap_or_else(|| panic!("the gem must be reported as {NOT_INSTALLED}.\nenvelope: {env}"));
    assert_eq!(skip["purl"], QUALIFIED_PURL, "envelope: {env}");
    assert!(find_other_project_skip(&env).is_none(), "envelope: {env}");
    assert!(!stdout.contains("rollback"), "envelope: {env}");
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 1, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains("Error: The targeted manifest patch matched no installed package:"),
        "stderr={stderr}"
    );
    assert!(
        !stderr.contains("another project") && !stderr.contains("rollback"),
        "stderr={stderr}"
    );
    assert!(
        stdout.contains(
            "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 not found on disk"
        ),
        "stdout={stdout}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// A lock on disk that bundler may not load is not a lock that was read:
/// with a `gems.rb` beside the `Gemfile`, which pair loads depends on the
/// Bundler that runs, so the `Gemfile.lock` here says nothing of the gem.
/// It keeps the not-installed result, and no `rollback` is advised.
#[test]
fn unread_lock_of_a_twin_manifest_keeps_the_not_installed_result() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_without_the_gem(&fx);
    std::fs::write(
        fx.project.path().join("gems.rb"),
        b"source 'https://rubygems.org'\n",
    )
    .unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 1, "envelope: {env}\nstderr:\n{stderr}");
    assert!(
        find_event(&env, "skipped", NOT_INSTALLED).is_some(),
        "envelope: {env}"
    );
    assert!(find_other_project_skip(&env).is_none(), "envelope: {env}");
    assert!(!stdout.contains("rollback"), "envelope: {env}");
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// The gem in no gem home at all, and not in the lock: nothing says where
/// it is, so this stays the all-miss failure of any package that is not
/// installed.
#[test]
fn gem_with_no_copy_anywhere_and_no_lock_entry_still_fails() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_without_the_gem(&fx);
    std::fs::remove_dir_all(home_dir(&fx).join("gems").join("rack-3.1.0")).unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 1, "envelope: {env}\nstderr:\n{stderr}");
    let skip = find_event(&env, "skipped", NOT_INSTALLED)
        .unwrap_or_else(|| panic!("the gem must be reported as {NOT_INSTALLED}.\nenvelope: {env}"));
    assert_eq!(skip["purl"], QUALIFIED_PURL, "envelope: {env}");
    assert!(find_other_project_skip(&env).is_none(), "envelope: {env}");

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 1, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains("Error: The targeted manifest patch matched no installed package:"),
        "stderr={stderr}"
    );
    assert!(
        stdout.contains(
            "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 not found on disk"
        ),
        "stdout={stdout}"
    );
}

/// A gem the lock holds only as a precompiled platform build is the
/// project's, though the lock inventory leaves it out. With the path
/// still empty and a copy of the version in the `gem env` home, it is not
/// another project's gem, and nothing tells the user to roll back a patch
/// the project needs. The lock resolves the gem, so it is the calm
/// lockfile-only skip of a gem `bundle install` has not installed yet
/// (#2452), as under a lock with a `ruby` entry.
#[test]
fn gem_the_lock_holds_as_a_platform_build_is_not_another_projects() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    std::fs::write(
        fx.project.path().join("Gemfile.lock"),
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.0-x86_64-linux)\n\n\
         PLATFORMS\n  x86_64-linux\n\nDEPENDENCIES\n  rack\n\nBUNDLED WITH\n   2.5.22\n",
    )
    .unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert!(
        find_other_project_skip(&env).is_none(),
        "the gem is the project's.\nenvelope: {env}"
    );
    let skip = find_event(&env, "skipped", NOT_INSTALLED)
        .unwrap_or_else(|| panic!("the gem must be reported as {NOT_INSTALLED}.\nenvelope: {env}"));
    assert!(
        skip["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("lockfile-only"),
        "envelope: {env}"
    );
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert!(!stdout.contains("rollback"), "envelope: {env}");
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// The other project's copy beside a gem of this project that is patched:
/// the run still succeeds, the copy has its skip, and nothing is reported
/// as having no installed package.
#[test]
fn another_projects_copy_beside_a_patched_gem_is_a_skip_not_a_warning() {
    let fx = build_fixture(Store::Explicit, Home::DefaultGem, ORIGINAL, QUALIFIED_PURL);
    write_lock(&fx);
    // A second record, for a gem only the gem env home holds.
    let other = home_dir(&fx)
        .join("gems")
        .join("thor-1.3.0")
        .join("lib")
        .join("thor.rb");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::write(&other, ORIGINAL).unwrap();
    let patched = patched_bytes();
    write_manifest(
        fx.project.path(),
        json!({
            QUALIFIED_PURL: patch_record(
                "66616c6c-6261-4b63-8368-6f6d65000000",
                one_file("lib/rack.rb", ORIGINAL, &patched),
            ),
            "pkg:gem/thor@1.3.0?platform=ruby": patch_record(
                "66616c6c-6261-4b63-8368-6f6d65000001",
                one_file("lib/thor.rb", ORIGINAL, &patched),
            ),
        }),
    );

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains(
            "Summary: 1 of 2 targeted patches applied, 0 already patched, 1 not applicable, \
             0 not found on disk"
        ),
        "stdout={stdout}"
    );
    assert!(
        stderr.contains("Warning: pkg:gem/thor@1.3.0?platform=ruby: gem-env home copy at "),
        "stderr={stderr}"
    );
    assert!(
        !stderr.contains("had no matching installed package"),
        "stderr={stderr}"
    );
    assert_eq!(std::fs::read(&other).unwrap(), ORIGINAL);
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), patched);
}

/// The same fresh clone with a `Gemfile.lock` that resolves the gem: a
/// calm lockfile-only skip, exit 0. The `bundle install` that follows puts
/// the gem in the project's path, and the next `apply` patches it there.
#[test]
fn explicit_path_with_nothing_installed_is_a_calm_skip_under_a_lock() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock(&fx);

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
    let skip = find_event(&env, "skipped", NOT_INSTALLED)
        .unwrap_or_else(|| panic!("the gem must be reported as {NOT_INSTALLED}.\nenvelope: {env}"));
    assert_eq!(skip["purl"], QUALIFIED_PURL, "envelope: {env}");
    assert!(
        skip["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("lockfile-only"),
        "envelope: {env}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains(
            "Note: 1 manifest patch targets a package not installed on this host \
             (resolved by the project lockfile; skipped):"
        ),
        "stderr={stderr}"
    );
    assert!(
        stdout.contains(
            "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 not found on disk"
        ),
        "stdout={stdout}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// A `Gemfile.lock` that names the fixture's gem only by its precompiled
/// platform builds, with no `ruby` entry: what Bundler 2.5 and 2.6 write,
/// and Bundler 4 after `bundle lock --remove-platform ruby`.
fn write_platform_only_lock(fx: &Fixture) {
    std::fs::write(
        fx.project.path().join("Gemfile.lock"),
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.0-arm64-darwin)\n    \
         rack (3.1.0-x86_64-linux)\n\n\
         PLATFORMS\n  arm64-darwin\n  x86_64-linux\n\nDEPENDENCIES\n  rack\n\n\
         BUNDLED WITH\n   2.6.9\n",
    )
    .unwrap();
}

/// Replace the fixture's manifest with one record per purl of `purls`.
/// The first carries the fixture's patch; each later one patches its own
/// build's bytes, as the platform builds of one release differ.
fn write_records(fx: &Fixture, purls: &[&str]) {
    let root = fx.project.path();
    let records: serde_json::Map<String, serde_json::Value> = purls
        .iter()
        .enumerate()
        .map(|(i, purl)| {
            let mut before = ORIGINAL.to_vec();
            if i > 0 {
                before.extend_from_slice(format!("# build {i}\n").as_bytes());
            }
            let after = [before.as_slice(), MARKER].concat();
            stage_blob(root, &git_sha256(&after), &after);
            let record = patch_record(
                &format!("66616c6c-6261-4b63-8368-6f6d6500000{i}"),
                one_file("lib/rack.rb", &before, &after),
            );
            (purl.to_string(), record)
        })
        .collect();
    write_manifest(root, serde_json::Value::Object(records));
}

const DARWIN_PURL: &str = "pkg:gem/rack@3.1.0?platform=arm64-darwin";
const LINUX_PURL: &str = "pkg:gem/rack@3.1.0?platform=x86_64-linux";
const MUSL_PURL: &str = "pkg:gem/rack@3.1.0?platform=x86_64-linux-musl";

/// #2452: the fresh clone again, with a lock that names the gem only by
/// its platform builds and a portable manifest (`scan --all-releases`)
/// that records a patch per build. The lock resolves the gem, so the
/// records are the same calm lockfile-only skip as under a lock with a
/// `ruby` entry, never the all-miss failure.
#[test]
fn nothing_installed_is_a_calm_skip_under_a_platform_only_lock() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_platform_only_lock(&fx);
    write_records(&fx, &[DARWIN_PURL, LINUX_PURL, MUSL_PURL]);

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    let events = env["events"].as_array().expect("events");
    for purl in [DARWIN_PURL, LINUX_PURL, MUSL_PURL] {
        let skip = events
            .iter()
            .find(|e| e["purl"] == purl)
            .unwrap_or_else(|| panic!("no event for {purl}.\nenvelope: {env}"));
        assert_eq!(skip["action"], "skipped", "envelope: {env}");
        assert_eq!(skip["errorCode"], NOT_INSTALLED, "envelope: {env}");
        assert!(
            skip["reason"]
                .as_str()
                .unwrap_or_default()
                .contains("lockfile-only"),
            "envelope: {env}"
        );
    }

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains(
            "Note: 3 manifest patches target packages not installed on this host \
             (resolved by the project lockfile; skipped):"
        ),
        "stderr={stderr}"
    );
    assert!(
        !stderr.contains("had no matching installed package") && !stderr.contains("Error:"),
        "stderr={stderr}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// #2452: one build is installed and patched, and the records of the
/// other builds get the note, not the "no matching installed package"
/// warning: the lock resolves the gem whether or not it has a `ruby`
/// entry.
#[test]
fn other_builds_of_an_installed_gem_are_a_note_under_a_platform_only_lock() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_platform_only_lock(&fx);
    write_records(&fx, &[LINUX_PURL, DARWIN_PURL, MUSL_PURL]);
    // The build this host installed, in the project's bundle path.
    let store = fx.bundle_path.as_ref().unwrap();
    let installed = store.join("gems/rack-3.1.0-x86_64-linux/lib/rack.rb");
    std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
    std::fs::write(&installed, ORIGINAL).unwrap();
    std::fs::create_dir_all(store.join("specifications")).unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(
        std::fs::read(&installed).unwrap(),
        patched_bytes(),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stderr.contains(
            "Note: 2 manifest patches target packages not installed on this host \
             (resolved by the project lockfile; skipped):"
        ),
        "stdout={stdout}\nstderr={stderr}"
    );
    for purl in [DARWIN_PURL, MUSL_PURL] {
        assert!(stderr.contains(&format!("  - {purl}")), "stderr={stderr}");
    }
    assert!(
        !stderr.contains("had no matching installed package"),
        "stderr={stderr}"
    );
}

/// A default gem only ever lives in the system home, and Bundler loads it
/// from there under any path: it is still patched.
#[test]
fn default_gem_in_the_gem_env_home_is_still_patched() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::DefaultGem,
        ORIGINAL,
        QUALIFIED_PURL,
    );

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), patched_bytes());

    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
}

/// A default gem beside the same version in the project's path: both
/// copies are patched (the multi-copy guarantee), exit 0, applied counts
/// both.
#[test]
fn default_gem_home_copy_is_patched_beside_the_store_copy() {
    let fx = build_fixture(Store::Explicit, Home::DefaultGem, ORIGINAL, QUALIFIED_PURL);

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        env["summary"]["applied"], 2,
        "both copies count.\nenvelope: {env}"
    );
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        patched_bytes()
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), patched_bytes());
    assert!(
        find_skip_event(&env).is_none(),
        "healthy home copies are patched, never best-effort-skipped.\nenvelope: {env}"
    );
}

/// With no explicit path Bundler installs into and loads from the
/// `gem env` homes: the copy there is the project's, and is patched.
#[test]
fn system_gems_home_copy_is_patched() {
    let fx = build_fixture(Store::SystemGems, Home::Installed, ORIGINAL, QUALIFIED_PURL);

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), patched_bytes());

    // The human render, on a fresh tree.
    let fx = build_fixture(Store::SystemGems, Home::Installed, ORIGINAL, QUALIFIED_PURL);
    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains(
            "Summary: 1 of 1 targeted patch applied, 0 already patched, 0 not found on disk"
        ),
        "stdout={stdout}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), patched_bytes());
}

/// Bundler is never installed into the project's path: the copy that
/// `gem install bundler` put in the gem home, with its spec outside
/// `specifications/default/`, is the one the project runs. `apply`
/// patches it, and `apply --check` judges it: drift before, in sync after.
#[test]
fn bundler_in_the_gem_env_home_is_patched_and_checked() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_without_the_gem(&fx);
    let home = home_dir(&fx);
    std::fs::remove_dir_all(home.join("gems").join("rack-3.1.0")).unwrap();
    let file = home
        .join("gems")
        .join("bundler-2.6.9")
        .join("lib")
        .join("bundler.rb");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, ORIGINAL).unwrap();
    std::fs::write(
        home.join("specifications").join("bundler-2.6.9.gemspec"),
        b"",
    )
    .unwrap();
    // A gem whose name only starts with `bundler-` is an ordinary gem,
    // even when a digit follows.
    let other = home
        .join("gems")
        .join("bundler-2fa-1.0.0")
        .join("lib")
        .join("bundler-2fa.rb");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::write(&other, ORIGINAL).unwrap();
    let patched = patched_bytes();
    const BUNDLER: &str = "pkg:gem/bundler@2.6.9?platform=ruby";
    const OTHER: &str = "pkg:gem/bundler-2fa@1.0.0?platform=ruby";
    write_manifest(
        fx.project.path(),
        json!({
            BUNDLER: patch_record(
                "66616c6c-6261-4b63-8368-6f6d65000002",
                one_file("lib/bundler.rb", ORIGINAL, &patched),
            ),
            OTHER: patch_record(
                "66616c6c-6261-4b63-8368-6f6d65000003",
                one_file("lib/bundler-2fa.rb", ORIGINAL, &patched),
            ),
        }),
    );

    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(
        code, 1,
        "the unpatched Bundler is drift.\nstdout={stdout}\nstderr={stderr}"
    );

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(std::fs::read(&file).unwrap(), patched);
    assert_eq!(
        std::fs::read(&other).unwrap(),
        ORIGINAL,
        "bundler-2fa is another project's gem"
    );
    let skip = find_other_project_skip(&env)
        .unwrap_or_else(|| panic!("bundler-2fa must be a {OTHER_PROJECT} skip.\nenvelope: {env}"));
    assert_eq!(skip["purl"], OTHER, "envelope: {env}");

    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
}

/// A deployment-style install under the default `vendor/bundle`: that
/// store is the project's one gem source, so the `gem env` home is not
/// searched and its copy is left alone.
#[test]
fn vendor_bundle_store_leaves_the_gem_env_home_copy_alone() {
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        patched_bytes()
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// A copy in the `gem env` home that an earlier release patched under an
/// explicit path stays restorable: `rollback` finds and restores it, with
/// the project's copy.
#[test]
fn rollback_restores_a_home_copy_an_earlier_run_patched() {
    let patched = patched_bytes();
    let fx = build_fixture(Store::Explicit, Home::Installed, &patched, QUALIFIED_PURL);
    std::fs::write(fx.store_file.as_ref().unwrap(), &patched).unwrap();

    let (code, stdout, stderr) = run_command(&fx, &["rollback"], &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        std::fs::read(&fx.home_file).unwrap(),
        ORIGINAL,
        "the home copy must be restored.\nenvelope: {env}"
    );
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        ORIGINAL,
        "the project's copy must be restored.\nenvelope: {env}"
    );
}

/// A copy in an env `BUNDLE_PATH` home that the app config's `path`
/// shadows, patched by a release that still took that home for the
/// project's (#2531): `apply` leaves it as it is and says nothing of it,
/// and `rollback` restores it with the project's copy.
#[test]
fn rollback_restores_a_shadowed_env_bundle_path_copy_an_earlier_run_patched() {
    let patched = patched_bytes();
    let fx = build_fixture(Store::Explicit, Home::Installed, ORIGINAL, QUALIFIED_PURL);
    let root = fx.project.path();
    let env_file = fx.store_file.as_ref().unwrap();
    std::fs::write(env_file, &patched).unwrap();
    std::fs::create_dir_all(root.join(".bundle")).unwrap();
    std::fs::write(
        root.join(".bundle").join("config"),
        "---\nBUNDLE_PATH: \"vendor/gems\"\n",
    )
    .unwrap();
    let config_file = stage_copy(&root.join("vendor").join("gems"), ORIGINAL);

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        !format!("{stdout}{stderr}")
            .contains(&fx.bundle_path.as_ref().unwrap().display().to_string()),
        "apply does not mention the shadowed home.\nstdout={stdout}\nstderr={stderr}"
    );
    assert_eq!(std::fs::read(&config_file).unwrap(), patched);
    assert_eq!(std::fs::read(env_file).unwrap(), patched);

    let (code, stdout, stderr) = run_command(&fx, &["rollback"], &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        std::fs::read(env_file).unwrap(),
        ORIGINAL,
        "the shadowed home's copy must be restored.\nenvelope: {env}"
    );
    assert_eq!(std::fs::read(&config_file).unwrap(), ORIGINAL);
}

/// A copy in the `gem env` home that an earlier release patched BESIDE
/// the project's own copy stays patched, and `apply` says nothing of it.
/// `rollback --preserve-state` restores both and keeps the record, and
/// the `apply` after it patches the project's copy alone.
#[test]
fn rollback_preserving_state_then_apply_unpatches_only_the_shared_copy() {
    let patched = patched_bytes();
    let fx = build_fixture(Store::Explicit, Home::Installed, &patched, QUALIFIED_PURL);
    write_lock(&fx);
    let store_file = fx.store_file.as_ref().unwrap();
    std::fs::write(store_file, &patched).unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        !format!("{stdout}{stderr}").contains(&home_dir(&fx).display().to_string()),
        "apply does not mention the shared copy.\nstdout={stdout}\nstderr={stderr}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), patched);

    let (code, stdout, stderr) = run_command(&fx, &["rollback"], &["--preserve-state"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(std::fs::read(store_file).unwrap(), ORIGINAL);
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
    assert_eq!(manifest_purls(&fx), vec![QUALIFIED_PURL.to_string()]);

    let (code, stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(std::fs::read(store_file).unwrap(), patched);
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// The `rollback` that `apply` names for another project's copy works
/// whatever that copy holds: one an earlier release patched is restored,
/// and one nothing ever wrote (as published, or with other content) is
/// left as it is. The record goes each time, and the run exits 0.
#[test]
fn rollback_of_another_projects_copy_drops_the_record_whatever_it_holds() {
    let patched = patched_bytes();
    let mut diverged = ORIGINAL.to_vec();
    diverged.extend_from_slice(b"# another project's edit\n");
    for (held, left) in [
        (patched.as_slice(), ORIGINAL),
        (ORIGINAL, ORIGINAL),
        (diverged.as_slice(), diverged.as_slice()),
    ] {
        let fx = build_fixture(Store::ExplicitEmpty, Home::Installed, held, QUALIFIED_PURL);
        write_lock_without_the_gem(&fx);

        let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
        assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
        assert_eq!(std::fs::read(&fx.home_file).unwrap(), held);

        let (code, stdout, stderr) = run_command(&fx, &["rollback"], &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(
            std::fs::read(&fx.home_file).unwrap(),
            left,
            "envelope: {env}"
        );
        assert_eq!(manifest_purls(&fx), Vec::<String>::new(), "envelope: {env}");
    }
}

/// A copy of another project that holds neither side of the patch, beside
/// the project's own patched copy: `rollback` restores the project's copy
/// and does not fail on a copy `apply` never wrote.
#[test]
fn rollback_does_not_fail_on_another_projects_diverged_copy() {
    let mut diverged = ORIGINAL.to_vec();
    diverged.extend_from_slice(b"# another project's edit\n");
    let fx = build_fixture(Store::Explicit, Home::Installed, &diverged, QUALIFIED_PURL);
    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        patched_bytes()
    );

    let (code, stdout, stderr) = run_command(&fx, &["rollback"], &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        ORIGINAL
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), diverged);
    assert_eq!(manifest_purls(&fx), Vec::<String>::new(), "envelope: {env}");
}

/// `remove` restores such a copy too, and drops the record.
#[test]
fn remove_restores_a_home_copy_an_earlier_run_patched() {
    let patched = patched_bytes();
    let fx = build_fixture(Store::Explicit, Home::Installed, &patched, QUALIFIED_PURL);
    std::fs::write(fx.store_file.as_ref().unwrap(), &patched).unwrap();

    let (code, stdout, stderr) = run_command(&fx, &["remove", BASE_PURL], &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        std::fs::read(&fx.home_file).unwrap(),
        ORIGINAL,
        "the home copy must be restored.\nenvelope: {env}"
    );
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        ORIGINAL,
        "the project's copy must be restored.\nenvelope: {env}"
    );
    assert_eq!(
        manifest_purls(&fx),
        Vec::<String>::new(),
        "the record must be dropped"
    );
}

// ── Failure semantics of a home copy that is written ────────────────────

/// Store copy patched + a default gem's home copy that matches NO variant
/// (foreign bytes, qualified record): the home copy becomes a per-copy
/// non-fatal `Skipped` event naming its path — exit 0, `applied` counts
/// the store copy.
#[test]
fn mismatched_home_copy_is_nonfatal_when_store_patched() {
    let foreign = b"totally different bytes\n";
    let fx = build_fixture(Store::Explicit, Home::DefaultGem, foreign, QUALIFIED_PURL);

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(
        code, 0,
        "a mismatched home copy must not fail the run.\nenvelope: {env}\nstderr:\n{stderr}"
    );
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(
        env["summary"]["applied"], 1,
        "the bundle-store copy counts as applied.\nenvelope: {env}"
    );
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        patched_bytes(),
        "store copy must be patched"
    );
    assert_eq!(
        std::fs::read(&fx.home_file).unwrap(),
        foreign,
        "the mismatched home copy must be left untouched"
    );

    let skip = find_skip_event(&env).unwrap_or_else(|| {
        panic!("envelope must carry a skipped event with reasonCode={SKIP_CODE}.\nenvelope: {env}")
    });
    assert_eq!(skip["purl"], BASE_PURL, "envelope: {env}");
    let reason = skip["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains(&home_dir(&fx).display().to_string()),
        "skip reason must name the home copy path; got: {reason}"
    );
}

/// `apply --check` uses the same copy classes: once the store copy is
/// patched, a home copy no variant matches is no drift — `apply` left it
/// alone and exited 0, so the check must not send CI back to an `apply`
/// that will never act on it.
#[test]
fn check_ignores_a_mismatched_home_copy_when_store_patched() {
    let fx = build_fixture(
        Store::Explicit,
        Home::DefaultGem,
        b"totally different bytes\n",
        QUALIFIED_PURL,
    );
    let (code, _, stderr) = run_apply(&fx, &["--json"]);
    assert_eq!(code, 0, "stderr:\n{stderr}");

    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(
        code, 0,
        "apply exited 0 on this tree, so --check must too.\nstdout={stdout}\nstderr={stderr}"
    );
}

/// Parity pin: with NO bundle-store copy (Bundler uses system gems), the
/// home copy IS the primary install — a mismatch there is a loud failure
/// (exit 1), as in plain apply.
#[test]
fn home_only_mismatch_keeps_loud_failure_parity() {
    let fx = build_fixture(
        Store::SystemGems,
        Home::Installed,
        b"totally different bytes\n",
        QUALIFIED_PURL,
    );

    let (code, stdout, _stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_ne!(
        code, 0,
        "a home-only mismatch must still fail the run (parity).\nenvelope: {env}"
    );
    assert!(
        find_skip_event(&env).is_none(),
        "no best-effort skip without a patched store copy.\nenvelope: {env}"
    );

    // `apply --check` on the same tree fails too: the copy holds no
    // release variant of the manifest's base, which is drift, never
    // "not installed, skipped".
    let (code, stdout, stderr) = run_apply(&fx, &["--check", "--json"]);
    assert_eq!(
        code, 1,
        "--check must match apply's exit.\nstdout={stdout}\nstderr={stderr}"
    );
    let env = parse_env(&stdout);
    assert!(
        env["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "failed"
                && e["purl"] == BASE_PURL
                && e["errorCode"] == "no_matching_variant"),
        "envelope: {env}"
    );
}

/// An ATTEMPTED apply that FAILS on a default gem's home copy converts to
/// the same non-fatal per-copy skip when the store copy applied. The
/// deterministic non-root failure: an UNQUALIFIED record's home copy with
/// locally-diverged bytes under `--strict` — the singleton exemption
/// drives it past the variant gate into `apply_package_patch`, whose
/// strict mismatch policy then refuses the write. (A root-owned system
/// gem dir's EACCES is the production shape; owner-run tests can't
/// produce it — `DirWriteGuard` defeats read-only-dir setups by design.)
#[test]
fn failing_home_copy_write_is_nonfatal_when_store_patched() {
    let mut diverged = ORIGINAL.to_vec();
    diverged.extend_from_slice(b"# local tweak\n");
    let fx = build_fixture(Store::Explicit, Home::DefaultGem, &diverged, BASE_PURL);

    let (code, stdout, stderr) = run_apply(&fx, &["--json", "--strict"]);
    let env = parse_env(&stdout);
    assert_eq!(
        code, 0,
        "a failing home copy write must not fail the run once the store copy applied.\nenvelope: {env}\nstderr:\n{stderr}"
    );
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        patched_bytes(),
        "store copy must be patched"
    );
    assert_eq!(
        std::fs::read(&fx.home_file).unwrap(),
        diverged,
        "strict refusal leaves the diverged home copy untouched"
    );
    let skip = find_skip_event(&env).unwrap_or_else(|| {
        panic!("write failure must surface as a {SKIP_CODE} skipped event.\nenvelope: {env}")
    });
    assert_eq!(skip["purl"], BASE_PURL, "envelope: {env}");
    let failed_events = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "failed")
        .count();
    assert_eq!(
        failed_events, 0,
        "no Failed event for a best-effort home copy.\nenvelope: {env}"
    );

    // `apply --check` agrees: the diverged home copy is best-effort, so
    // the patched store copy is what it judges.
    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(
        code, 0,
        "apply exited 0 on this tree, so --check must too.\nstdout={stdout}\nstderr={stderr}"
    );
}

/// The human render of the mismatch skip: the per-copy warning names the
/// skipped copy's path and says why the skip is safe.
#[test]
fn mismatched_home_copy_warns_on_human_stderr() {
    let foreign = b"totally different bytes\n";
    let fx = build_fixture(Store::Explicit, Home::DefaultGem, foreign, QUALIFIED_PURL);

    let (code, _stdout, stderr) = run_apply(&fx, &[]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(
        stderr.contains("Warning: ") && stderr.contains("was not patched"),
        "the best-effort skip must print its human warning; stderr={stderr}"
    );
    assert!(
        stderr.contains(&format!("gem-env home copy at {}", home_dir(&fx).display())),
        "the warning must name the home copy; stderr={stderr}"
    );
    assert!(
        stderr.contains("bundle-path copy — the one bundler loads — is patched"),
        "the warning must explain why the skip is safe; stderr={stderr}"
    );
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        patched_bytes()
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), foreign);
}

// ── A gemrc that moves the `gem` command's directories (#2317) ──────────

/// A `gem` that answers as the real command does under a gemrc that sets
/// `gemhome`: `env gemdir` and `env gempath` name `gemrc_home`, and only
/// with `--norc` the home Ruby itself loads from, `ruby_home`.
fn install_fake_gem_with_gemrc(bin_dir: &Path, gemrc_home: &Path, ruby_home: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let script = format!(
        "#!/bin/sh\n\
         [ \"$1\" = env ] || exit 1\n\
         case \"$2\" in gemdir|gempath) ;; *) exit 1 ;; esac\n\
         for arg in \"$@\"; do\n\
         if [ \"$arg\" = --norc ]; then printf '%s\\n' \"{ruby}\"; exit 0; fi\n\
         done\n\
         printf '%s\\n' \"{gemrc}\"\n",
        ruby = ruby_home.display(),
        gemrc = gemrc_home.display(),
    );
    let bin = bin_dir.join("gem");
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The system-gems fixture under such a gemrc: `gem-home` is the home
/// Ruby loads the project's gem from. Returns the copy in the gemrc's
/// directory, staged when `gemrc_copy` is given.
fn under_a_gemrc(fx: &Fixture, gemrc_copy: Option<&[u8]>) -> PathBuf {
    let gemrc_home = fx.project.path().join("gemrc-home");
    std::fs::create_dir_all(gemrc_home.join("gems")).unwrap();
    install_fake_gem_with_gemrc(&fx.bin_dir, &gemrc_home, &home_dir(fx));
    match gemrc_copy {
        Some(bytes) => stage_copy(&gemrc_home, bytes),
        None => gemrc_home.join("gems/rack-3.1.0/lib/rack.rb"),
    }
}

/// `gemhome` in a gemrc, and the gem installed where Bundler put it
/// (Ruby's own gem home): the gem is installed, so `apply` patches it and
/// the check judges it. On `main` both exited 0 with the patch "not
/// installed, skipped", and the copy Ruby loads stayed unpatched.
#[test]
fn a_gemrc_gemhome_does_not_hide_the_copy_ruby_loads() {
    let fx = build_fixture(Store::SystemGems, Home::Installed, ORIGINAL, BASE_PURL);
    write_lock(&fx);
    let gemrc_file = under_a_gemrc(&fx, None);

    let (code, stdout, stderr) = run_command(&fx, &["apply", "--check"], &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(
        code, 1,
        "the unpatched copy Ruby loads is drift.\nenvelope: {env}\nstderr:\n{stderr}"
    );

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(
        std::fs::read(&fx.home_file).unwrap(),
        patched_bytes(),
        "the copy Ruby loads must be patched"
    );
    assert!(!gemrc_file.exists(), "nothing is written for the gemrc");

    let (code, stdout, stderr) = run_command(&fx, &["apply", "--check"], &["--json"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
}

/// The gemrc's directory holds the same gem version (it is where
/// `gem install` puts gems on that machine). The project loads nothing
/// from it: the copy Ruby loads is the one patched and checked, and the
/// gemrc's copy is not written. On `main` the gemrc's copy was patched
/// and attested while the application kept loading unpatched code.
#[test]
fn a_copy_in_the_gemrc_gemhome_is_not_patched_in_place_of_rubys() {
    let fx = build_fixture(Store::SystemGems, Home::Installed, ORIGINAL, BASE_PURL);
    write_lock(&fx);
    let gemrc_file = under_a_gemrc(&fx, Some(ORIGINAL));

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(
        std::fs::read(&fx.home_file).unwrap(),
        patched_bytes(),
        "the copy Ruby loads must be patched"
    );
    assert_eq!(
        std::fs::read(&gemrc_file).unwrap(),
        ORIGINAL,
        "the gemrc's copy is not one the project loads"
    );

    // The check reads the copy Ruby loads: put the upstream bytes back
    // there, leave patched bytes in the gemrc's copy, and it is drift.
    std::fs::write(&fx.home_file, ORIGINAL).unwrap();
    std::fs::write(&gemrc_file, patched_bytes()).unwrap();
    let (code, stdout, stderr) = run_command(&fx, &["apply", "--check"], &["--json"]);
    assert_eq!(
        code, 1,
        "a patched copy in the gemrc's directory proves nothing.\n{stdout}\n{stderr}"
    );
}

// ── A gem the lock takes from a `GIT` or `PATH` source (#2560) ──────────

const GIT_SECTION: &str = "GIT\n  remote: https://example.com/forks/rack.git\n  \
    revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n    rack (3.1.0)\n\n";
const PATH_SECTION: &str = "PATH\n  remote: forks/rack\n  specs:\n    rack (3.1.0)\n\n";

/// A `Gemfile.lock` that opens with `sections` (source sections, each
/// ending in a blank line) and whose `GEM` section resolves `specs`.
fn write_lock_with(fx: &Fixture, sections: &str, specs: &[&str]) {
    let specs: String = specs.iter().map(|spec| format!("    {spec}\n")).collect();
    std::fs::write(
        fx.project.path().join("Gemfile.lock"),
        format!(
            "{sections}GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack!\n\nBUNDLED WITH\n   2.5.22\n"
        ),
    )
    .unwrap();
}

/// The file of the copy Bundler would load from the fixture's store or,
/// under system gems, from the `gem env` home.
fn registry_copy(fx: &Fixture) -> &Path {
    fx.store_file.as_deref().unwrap_or(&fx.home_file)
}

/// A registry copy of rack 3.1.0 sits in the gem home Bundler installs the
/// project's gems into (the install from before the Gemfile moved rack to
/// a git or path source left it there; `bundle install` never removes
/// it), and the lock now takes rack from a `GIT` or `PATH` section.
/// Bundler loads the checkout, never that copy. `apply` leaves it alone,
/// counts nothing as applied, and says which section the lock takes the
/// gem from and how to drop the record; `apply --check` does not count the
/// patch as checked. On `main` the copy was patched, `applied` was 1 and
/// the check said "Patches are in sync (1 patch checked)".
#[test]
fn a_registry_copy_of_a_gem_the_lock_takes_from_git_or_path_is_not_written() {
    // The rule goes by the gem's name: a section at another version takes
    // the gem all the same. A `PATH` remote spelled like vendored wiring,
    // with no vendor ledger behind it, is a `PATH` section like any other.
    let other_version = GIT_SECTION.replace("rack (3.1.0)", "rack (3.2.0)");
    let unowned = ".socket/vendor/gem/9a1c3e5f-0000-4000-8000-000000002560/rack-3.1.0";
    let spelled_vendored = format!("PATH\n  remote: {unowned}\n  specs:\n    rack (3.1.0)\n\n");
    for (label, section, remote) in [
        ("GIT", GIT_SECTION, "https://example.com/forks/rack.git"),
        ("PATH", PATH_SECTION, "forks/rack"),
        (
            "GIT",
            other_version.as_str(),
            "https://example.com/forks/rack.git",
        ),
        ("PATH", spelled_vendored.as_str(), unowned),
    ] {
        for store in [Store::VendorBundle, Store::Explicit, Store::SystemGems] {
            let fx = build_fixture(store, Home::Installed, ORIGINAL, QUALIFIED_PURL);
            write_lock_with(&fx, section, &[]);
            let copy = registry_copy(&fx);

            let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
            let env = parse_env(&stdout);
            assert_eq!(code, 0, "{label}: envelope: {env}\nstderr:\n{stderr}");
            assert_eq!(env["status"], "success", "{label}: envelope: {env}");
            assert_eq!(
                std::fs::read(copy).unwrap(),
                ORIGINAL,
                "{label}: Bundler never loads the registry copy, so apply must not write \
                 it.\nenvelope: {env}"
            );
            assert_eq!(
                std::fs::read(&fx.home_file).unwrap(),
                ORIGINAL,
                "{label}: envelope: {env}"
            );
            assert_eq!(
                env["summary"]["applied"], 0,
                "{label}: no patch reached code the project runs.\nenvelope: {env}"
            );
            assert!(
                !env["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["action"] == "applied"),
                "{label}: envelope: {env}"
            );
            assert!(
                find_event(&env, "skipped", NOT_INSTALLED).is_none(),
                "{label}: the lock lists the gem: it is not \"not installed\".\nenvelope: {env}"
            );
            let skip = find_other_project_skip(&env).unwrap_or_else(|| {
                panic!("{label}: the record must be a {OTHER_PROJECT} skip.\nenvelope: {env}")
            });
            assert_eq!(skip["purl"], QUALIFIED_PURL, "{label}: envelope: {env}");
            let reason = skip["reason"].as_str().unwrap_or_default();
            let rollback = format!(
                "socket-patch rollback {BASE_PURL} --cwd {}",
                fx.project.path().display()
            );
            let copy_dir = copy.parent().unwrap().parent().unwrap();
            assert!(
                reason.contains(&format!(
                    "the copy at {} was not patched: the project's lock takes rack from \
                     its `{label}` section ({remote})",
                    copy_dir.display()
                )) && reason.contains(&rollback),
                "{label}: the skip must name the copy, the lock section and the rollback; \
                 got: {reason}"
            );
            assert!(
                !reason.contains("another project") && !reason.contains("does not list"),
                "{label}: the lock lists the gem; got: {reason}"
            );

            // The check does not vouch for the copy either.
            let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
            assert_eq!(code, 0, "{label}: stdout={stdout}\nstderr={stderr}");
            assert!(
                stdout.contains("0 patches checked") && !stdout.contains("1 patch checked"),
                "{label}: stdout={stdout}"
            );

            // The human run: a warning, and a summary that counts no patch
            // as applied.
            let (code, stdout, stderr) = run_apply(&fx, &[]);
            assert_eq!(code, 0, "{label}: stdout={stdout}\nstderr={stderr}");
            assert!(
                stderr.contains(&format!("Warning: {QUALIFIED_PURL}: the copy at "))
                    && stderr.contains(&format!("its `{label}` section"))
                    && stderr.contains(&rollback),
                "{label}: stderr={stderr}"
            );
            assert!(!stderr.contains("Error:"), "{label}: stderr={stderr}");
            assert!(
                stdout.contains(
                    "Summary: 0 of 1 targeted patch applied, 0 already patched, \
                     1 not applicable, 0 not found on disk"
                ),
                "{label}: stdout={stdout}"
            );
            assert_eq!(std::fs::read(copy).unwrap(), ORIGINAL, "{label}");

            // `--silent` is errors only, and this is not one.
            let (code, stdout, stderr) = run_apply(&fx, &["--silent"]);
            assert_eq!(code, 0, "{label}: stdout={stdout}\nstderr={stderr}");
            assert_eq!(format!("{stdout}{stderr}"), "", "{label}");
        }
    }
}

/// The rule goes by the gem's name in the lock. A gem the lock takes from
/// its `GEM` section is still patched beside another gem's `GIT` section,
/// and so is one in a `PLUGIN SOURCE` section, whose plugin decides where
/// it is installed.
#[test]
fn a_gem_the_lock_takes_from_a_registry_or_a_plugin_source_is_still_patched() {
    let other_git = "GIT\n  remote: https://example.com/forks/thor.git\n  \
        revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n    thor (1.3.0)\n\n";
    let plugin = "PLUGIN SOURCE\n  remote: s3://gems.example.com/\n  type: aws-s3\n  \
        specs:\n    rack (3.1.0)\n\n";
    for (label, sections, specs) in [
        (
            "another gem's GIT section",
            other_git,
            &["rack (3.1.0)"][..],
        ),
        ("a PLUGIN SOURCE section", plugin, &[][..]),
    ] {
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        write_lock_with(&fx, sections, specs);

        let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "{label}: envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(env["summary"]["applied"], 1, "{label}: envelope: {env}");
        assert_eq!(
            std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
            patched_bytes(),
            "{label}"
        );
    }
}

/// A `PATH` section that names the installed copy itself, or the directory
/// that holds it, is the copy Bundler loads: it is still patched.
/// Bundler's path source globs `{,*,*/*}.gemspec`, so a gem's root is the
/// section's directory or one directly below it (run with Bundler 4.0.18:
/// a gemspec two directories down is "Could not find gem"). Further up,
/// the copy is no gem of that source. The gem home itself is one such
/// directory: Bundler finds `specifications/rack-3.1.0.gemspec` there and
/// takes `specifications/` for the gem's root, never `gems/rack-3.1.0`.
#[test]
fn a_copy_that_is_the_path_source_itself_is_still_patched() {
    for (remote, loaded) in [
        ("vendor/bundle/gems/rack-3.1.0", true),
        ("./vendor/bundle/gems/rack-3.1.0/", true),
        ("vendor/bundle/gems", true),
        ("vendor/bundle", false),
        ("vendor", false),
        (".", false),
    ] {
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        let section = format!("PATH\n  remote: {remote}\n  specs:\n    rack (3.1.0)\n\n");
        write_lock_with(&fx, &section, &[]);

        let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "{remote}: envelope: {env}\nstderr:\n{stderr}");
        let (applied, bytes) = match loaded {
            true => (1, patched_bytes()),
            false => (0, ORIGINAL.to_vec()),
        };
        assert_eq!(
            env["summary"]["applied"], applied,
            "{remote}: envelope: {env}"
        );
        assert_eq!(
            std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
            bytes,
            "{remote}"
        );
    }

    // The same with the section's directory given as an absolute path.
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    let remote = fx.project.path().join("vendor/bundle/gems/rack-3.1.0");
    let section = format!(
        "PATH\n  remote: {}\n  specs:\n    rack (3.1.0)\n\n",
        remote.display()
    );
    write_lock_with(&fx, &section, &[]);
    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
}

/// The copy an earlier release patched (it took the registry copy for the
/// gem the project runs): `apply` does not touch it again and names the
/// `rollback` that restores it and drops the record, and that `rollback`
/// does both. A copy nothing wrote is left as it is, and its record goes
/// too.
#[test]
fn rollback_restores_a_registry_copy_of_a_git_gem_and_drops_the_record() {
    let patched = patched_bytes();
    for (held, left) in [(patched.as_slice(), ORIGINAL), (ORIGINAL, ORIGINAL)] {
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        write_lock_with(&fx, GIT_SECTION, &[]);
        let copy = fx.store_file.as_ref().unwrap();
        std::fs::write(copy, held).unwrap();

        let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
        assert!(find_other_project_skip(&env).is_some(), "envelope: {env}");
        assert_eq!(std::fs::read(copy).unwrap(), held, "envelope: {env}");

        let (code, stdout, stderr) = run_command(&fx, &["rollback", BASE_PURL], &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(std::fs::read(copy).unwrap(), left, "envelope: {env}");
        assert_eq!(manifest_purls(&fx), Vec::<String>::new(), "envelope: {env}");
    }
}

/// Give the fixture's record a vulnerability, so `vex` has a statement to
/// attest.
fn add_vulnerability(fx: &Fixture) {
    let manifest = fx.project.path().join(".socket").join("manifest.json");
    let text = std::fs::read_to_string(&manifest).unwrap().replace(
        r#""vulnerabilities": {}"#,
        r#""vulnerabilities": { "GHSA-gitp-gitp-gitp": {
            "cves": ["CVE-2026-2560"], "summary": "synthetic",
            "severity": "high", "description": "synthetic"
        }}"#,
    );
    assert!(text.contains("GHSA-gitp-gitp-gitp"));
    std::fs::write(&manifest, text).unwrap();
}

/// `vex` does not attest the patch on that copy's account. The leftover
/// copy holds the patched bytes here (a release with the defect wrote
/// them), and the code the project runs is the checkout, which nothing
/// patched: there is no `not_affected` statement to make. On `main` this
/// was `not_affected`, `inline_mitigations_already_exist`.
#[test]
fn vex_does_not_attest_a_patched_registry_copy_of_a_git_or_path_gem() {
    for (label, section) in [("GIT", GIT_SECTION), ("PATH", PATH_SECTION)] {
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        write_lock_with(&fx, section, &[]);
        std::fs::write(fx.store_file.as_ref().unwrap(), patched_bytes()).unwrap();
        add_vulnerability(&fx);

        let (code, stdout, stderr) =
            run_command(&fx, &["vex"], &["--product", "pkg:gem/app@1.0.0"]);
        assert!(
            !stdout.contains("not_affected"),
            "{label}: vex attested a copy Bundler never loads (exit {code}).\
             \nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains(&format!("omitting {QUALIFIED_PURL} from VEX")),
            "{label}: stderr:\n{stderr}"
        );

        // The control: the same tree under a lock that takes the gem from
        // rubygems.org is attested.
        write_lock(&fx);
        let (code, stdout, stderr) =
            run_command(&fx, &["vex"], &["--product", "pkg:gem/app@1.0.0"]);
        assert_eq!(code, 0, "{label}: stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(
            stdout.contains("not_affected"),
            "{label}: vex doc:\n{stdout}"
        );
    }
}

/// `vex` and `apply --check` also read a `.bundle/config` path outside the
/// project, which `apply` refuses to write (#709). A registry copy there
/// of a gem the lock takes from a `GIT` section is judged no more than one
/// in the project's own store: patched, it is not attested; unpatched, it
/// is not drift. Under a lock that takes the gem from rubygems.org the
/// same copy is judged both ways.
#[test]
fn a_registry_copy_under_an_out_of_tree_bundle_path_is_not_judged_for_a_git_gem() {
    let fx = build_fixture(Store::SystemGems, Home::Installed, ORIGINAL, QUALIFIED_PURL);
    std::fs::remove_dir_all(home_dir(&fx).join("gems").join("rack-3.1.0")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let copy = stage_copy(&outside.path().join("ruby").join("3.3.0"), &patched_bytes());
    let config = fx.project.path().join(".bundle");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config"),
        format!("---\nBUNDLE_PATH: \"{}\"\n", outside.path().display()),
    )
    .unwrap();
    add_vulnerability(&fx);
    let vex = |fx: &Fixture| run_command(fx, &["vex"], &["--product", "pkg:gem/app@1.0.0"]);

    // The control: the lock takes the gem from rubygems.org.
    write_lock(&fx);
    let (code, stdout, stderr) = vex(&fx);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("not_affected"), "vex doc:\n{stdout}");
    std::fs::write(&copy, ORIGINAL).unwrap();
    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 1, "an unpatched copy is drift.\n{stdout}\n{stderr}");

    // The lock takes the gem from a `GIT` section.
    write_lock_with(&fx, GIT_SECTION, &[]);
    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("0 patches checked"), "stdout={stdout}");
    std::fs::write(&copy, patched_bytes()).unwrap();
    let (code, stdout, stderr) = vex(&fx);
    assert!(
        !stdout.contains("not_affected"),
        "vex attested a copy Bundler never loads (exit {code}).\
         \nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("omitting {QUALIFIED_PURL} from VEX")),
        "stderr:\n{stderr}"
    );
}

/// The lock's `remote:` is text from a project file. Bundler writes a git
/// remote as the Gemfile gives it, so a URL with a token in it lands in
/// the lock, and any line of a lock can carry control characters. The
/// skip names the remote without the credential and without them, on
/// stderr and in the `--json` event alike. The second remote hides its
/// `://` behind a control character: the URL is only one once that is
/// gone, so the characters are removed before the credential is looked
/// for.
#[test]
fn the_skip_names_the_remote_without_its_credential_or_control_characters() {
    for remote in [
        "https://ci-bot:ghp_SECRETTOKEN123@git.example.com/forks/rack.git\u{1b}[2K\u{1b}[1A",
        "https:\u{1}//ci-bot:ghp_SECRETTOKEN123@git.example.com/forks/rack.git",
    ] {
        let section = format!(
            "GIT\n  remote: {remote}\n  revision: 0123456789abcdef0123456789abcdef01234567\n  \
             specs:\n    rack (3.1.0)\n\n"
        );
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        write_lock_with(&fx, &section, &[]);

        let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
        let skip = find_other_project_skip(&env).unwrap_or_else(|| {
            panic!("the record must be a {OTHER_PROJECT} skip.\nenvelope: {env}")
        });
        let reason = skip["reason"].as_str().unwrap_or_default();
        assert!(
            reason.contains("its `GIT` section (https://")
                && reason.contains("@git.example.com/forks/rack.git"),
            "the remote is named, as text: {reason}"
        );

        let (code, human_out, human_err) = run_apply(&fx, &[]);
        assert_eq!(code, 0, "stdout={human_out}\nstderr={human_err}");
        assert!(
            human_err.contains("its `GIT` section"),
            "stderr={human_err}"
        );
        for output in [&stdout, &stderr, &human_out, &human_err] {
            assert!(
                !output.contains("ghp_SECRETTOKEN123") && !output.contains("ci-bot"),
                "the credential must not be printed: {output}"
            );
            assert!(
                !output.chars().any(|c| c.is_control() && c != '\n'),
                "no control character may reach the terminal: {output:?}"
            );
        }
    }
}

/// A `--global` run has no project: the lock in `--cwd` says nothing about
/// the copies under `--global-prefix`, and they are patched as before.
#[test]
fn a_global_run_does_not_ask_the_projects_lock() {
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_with(&fx, GIT_SECTION, &[]);
    let copy = fx.store_file.as_ref().unwrap();
    let gems = copy.parent().unwrap().parent().unwrap().parent().unwrap();

    let (code, stdout, stderr) = run_apply(
        &fx,
        &["-g", "--global-prefix", gems.to_str().unwrap(), "--json"],
    );
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(std::fs::read(copy).unwrap(), patched_bytes());
}

/// The record can sit in another project's manifest (`--manifest-path`).
/// The remedy the skip names repeats the flag, so the `rollback` acts on
/// the manifest the run read: it drops the record there. Without the flag
/// it would look for the record in the manifest of `--cwd`.
#[test]
fn the_rollback_the_skip_names_repeats_the_manifest_path() {
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_with(&fx, GIT_SECTION, &[]);
    // The manifest and its blobs live in another directory.
    let elsewhere = tempfile::tempdir().unwrap();
    let socket = elsewhere.path().join(".socket");
    std::fs::rename(fx.project.path().join(".socket"), &socket).unwrap();
    let manifest = socket.join("manifest.json");
    let manifest = manifest.to_str().unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &["--manifest-path", manifest, "--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    let skip = find_other_project_skip(&env)
        .unwrap_or_else(|| panic!("the record must be a {OTHER_PROJECT} skip.\nenvelope: {env}"));
    let reason = skip["reason"].as_str().unwrap_or_default();
    let rollback = format!(
        "socket-patch rollback {BASE_PURL} --cwd {} --manifest-path {manifest}`",
        fx.project.path().display()
    );
    assert!(reason.contains(&rollback), "got: {reason}");

    let (code, stdout, stderr) = run_command(
        &fx,
        &["rollback", BASE_PURL],
        &["--manifest-path", manifest, "--json"],
    );
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    let left: serde_json::Value =
        serde_json::from_slice(&std::fs::read(socket.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        left["patches"].as_object().map(|patches| patches.len()),
        Some(0),
        "the record must be gone from the manifest the run read: {left}"
    );
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        ORIGINAL
    );
}

/// A lock with a byte that is not UTF-8 in it (a `remote:` whose path
/// carries a Latin-1 name) is still a lock: its sections say which gems
/// come from a `GIT` or `PATH` source, and gem names are plain ASCII. The
/// rule must not switch off because one line does not decode. The copy is
/// left alone and the record is the calm skip, as under a clean lock.
#[test]
fn a_lock_with_a_byte_that_is_not_utf8_still_names_its_git_gems() {
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    let mut lock = b"GIT\n  remote: https://example.com/caf".to_vec();
    lock.push(0xe9);
    lock.extend_from_slice(
        b"/rack.git\n  revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n    \
          rack (3.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\n\
          PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack!\n\nBUNDLED WITH\n   2.5.22\n",
    );
    std::fs::write(fx.project.path().join("Gemfile.lock"), lock).unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        ORIGINAL,
        "the lock takes rack from its GIT section; apply wrote the registry copy.\
         \nenvelope: {env}\nstderr:\n{stderr}"
    );
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
    let skip = find_other_project_skip(&env)
        .unwrap_or_else(|| panic!("the record must be a {OTHER_PROJECT} skip.\nenvelope: {env}"));
    assert!(
        skip["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("its `GIT` section (https://example.com/caf"),
        "envelope: {env}"
    );

    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("0 patches checked"), "stdout={stdout}");
}

// ── A leftover copy of a version the lock moved off (#2565) ─────────────

/// A `Gemfile.lock` whose source sections are `sections` as written (each
/// ends in a blank line).
fn write_lock_sections(fx: &Fixture, sections: &str) {
    std::fs::write(
        fx.project.path().join("Gemfile.lock"),
        format!("{sections}PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\nBUNDLED WITH\n   2.5.22\n"),
    )
    .unwrap();
}

/// A `GEM` section of rubygems.org that resolves `specs`.
fn gem_section(specs: &[&str]) -> String {
    let specs: String = specs.iter().map(|spec| format!("    {spec}\n")).collect();
    format!("GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}\n")
}

/// The project moved from rack 3.1.0 to 3.2.0. `bundle install` leaves
/// the 3.1.0 copy in the project's own Bundler path (only `bundle clean`
/// removes it), and Bundler loads 3.2.0, which the lock lists. `apply`
/// does not write the leftover copy and counts nothing as applied: the
/// record is a skip that names the copy, the version the lock resolves
/// and the `rollback` that drops the record. On `main` the copy was
/// patched and `applied` was 1.
#[test]
fn a_leftover_copy_of_a_version_the_lock_moved_off_is_not_written() {
    let plugin = "PLUGIN SOURCE\n  remote: s3://gems.example.com/\n  type: aws-s3\n  \
        specs:\n    rack (3.2.0)\n\n";
    for (label, sections) in [
        ("the ruby gem", gem_section(&["rack (3.2.0)"])),
        (
            "a platform build",
            gem_section(&["rack (3.2.0-x86_64-linux)"]),
        ),
        ("a plugin source", plugin.to_string()),
    ] {
        for store in [Store::VendorBundle, Store::Explicit] {
            let fx = build_fixture(store, Home::Installed, ORIGINAL, QUALIFIED_PURL);
            write_lock_sections(&fx, &sections);
            let copy = fx.store_file.as_ref().unwrap();

            let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
            let env = parse_env(&stdout);
            assert_eq!(code, 0, "{label}: envelope: {env}\nstderr:\n{stderr}");
            assert_eq!(env["status"], "success", "{label}: envelope: {env}");
            assert_eq!(
                std::fs::read(copy).unwrap(),
                ORIGINAL,
                "{label}: Bundler never loads the leftover copy, so apply must not write \
                 it.\nenvelope: {env}"
            );
            assert_eq!(
                std::fs::read(&fx.home_file).unwrap(),
                ORIGINAL,
                "{label}: envelope: {env}"
            );
            assert_eq!(
                env["summary"]["applied"], 0,
                "{label}: no patch reached code the project runs.\nenvelope: {env}"
            );
            assert!(
                find_event(&env, "skipped", NOT_INSTALLED).is_none(),
                "{label}: envelope: {env}"
            );
            let skip = find_other_project_skip(&env).unwrap_or_else(|| {
                panic!("{label}: the record must be a {OTHER_PROJECT} skip.\nenvelope: {env}")
            });
            assert_eq!(skip["purl"], QUALIFIED_PURL, "{label}: envelope: {env}");
            let reason = skip["reason"].as_str().unwrap_or_default();
            let rollback = format!(
                "socket-patch rollback {BASE_PURL} --cwd {}",
                fx.project.path().display()
            );
            let copy_dir = copy.parent().unwrap().parent().unwrap();
            assert!(
                reason.contains(&format!(
                    "the copy at {} was not patched: the project's lock resolves rack at \
                     3.2.0, so Bundler loads that version and never this copy",
                    copy_dir.display()
                )) && reason.contains(&rollback),
                "{label}: the skip must name the copy, the locked version and the \
                 rollback; got: {reason}"
            );
            assert!(
                !reason.contains("another project") && !reason.contains("does not list"),
                "{label}: the lock lists the gem; got: {reason}"
            );

            // The human run: a warning, and a summary that counts no patch
            // as applied.
            let (code, stdout, stderr) = run_apply(&fx, &[]);
            assert_eq!(code, 0, "{label}: stdout={stdout}\nstderr={stderr}");
            assert!(
                stderr.contains(&format!("Warning: {QUALIFIED_PURL}: the copy at "))
                    && stderr.contains("the project's lock resolves rack at 3.2.0")
                    && stderr.contains(&rollback),
                "{label}: stderr={stderr}"
            );
            assert!(!stderr.contains("Error:"), "{label}: stderr={stderr}");
            assert!(
                stdout.contains(
                    "Summary: 0 of 1 targeted patch applied, 0 already patched, \
                     1 not applicable, 0 not found on disk"
                ),
                "{label}: stdout={stdout}"
            );
            assert_eq!(std::fs::read(copy).unwrap(), ORIGINAL, "{label}");

            // `--silent` is errors only, and this is not one.
            let (code, stdout, stderr) = run_apply(&fx, &["--silent"]);
            assert_eq!(code, 0, "{label}: stdout={stdout}\nstderr={stderr}");
            assert_eq!(format!("{stdout}{stderr}"), "", "{label}");
        }
    }
}

/// `apply --check` does not vouch for the leftover copy either: the record
/// is stale, and the remedy it names is the `rollback`. `scan --prune`
/// would keep the record, since a copy of its version is still on disk.
/// On `main` the check said "Patches are in sync (1 patch checked)".
#[test]
fn check_calls_the_record_of_a_leftover_copy_stale_and_names_the_rollback() {
    // The stale check reads every source section, as the copy filter does.
    let plugin = "PLUGIN SOURCE\n  remote: s3://gems.example.com/\n  type: aws-s3\n  \
        specs:\n    rack (3.2.0)\n\n";
    for (held, sections) in [
        (ORIGINAL.to_vec(), gem_section(&["rack (3.2.0)"])),
        (patched_bytes(), gem_section(&["rack (3.2.0)"])),
        (patched_bytes(), plugin.to_string()),
    ] {
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        write_lock_sections(&fx, &sections);
        std::fs::write(fx.store_file.as_ref().unwrap(), &held).unwrap();

        let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
        assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
        assert!(
            stdout.contains("Patches are in sync (0 patches checked; 1 patch stale, skipped)."),
            "stdout={stdout}"
        );
        // The command carries the run's own scope flags after `--cwd`.
        let rollback = format!(
            "run `socket-patch rollback '{QUALIFIED_PURL}' --cwd {}",
            fx.project.path().display()
        );
        assert!(
            stderr.contains(&format!(
                "  - {QUALIFIED_PURL} (the project lockfile resolves 3.2.0)"
            )) && stderr.contains("that Bundler does not load is still on disk")
                && stderr.contains(&rollback),
            "stderr={stderr}"
        );
        assert!(
            !stderr.contains("scan --prune"),
            "the prune keeps the record of a gem that is on disk.\nstderr={stderr}"
        );

        let (code, stdout, stderr) = run_apply(&fx, &["--check", "--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
        let stale = find_event(&env, "skipped", "patch_stale")
            .unwrap_or_else(|| panic!("the record must be a patch_stale skip.\nenvelope: {env}"));
        let reason = stale["reason"].as_str().unwrap_or_default();
        assert!(
            reason.contains(&rollback) && !reason.contains("scan --prune"),
            "reason={reason}"
        );
    }

    // With no copy of the record's version on disk the prune removes the
    // record, and is the remedy.
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_sections(&fx, &gem_section(&["rack (3.2.0)"]));
    let store = fx.project.path().join("vendor").join("bundle");
    std::fs::remove_dir_all(store.join("gems").join("rack-3.1.0")).unwrap();
    std::fs::remove_dir_all(home_dir(&fx).join("gems").join("rack-3.1.0")).unwrap();
    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains("socket-patch scan --prune") && !stderr.contains("rollback"),
        "stderr={stderr}"
    );
}

/// What the rule leaves alone. A copy in the project's own path is still
/// patched when:
///
/// - the lock lists its version, beside another one or as a platform
///   build only;
/// - the lock does not list the gem at all (nothing says the project
///   replaced it);
/// - the lock is one Bundler would refuse (a merge conflict): it does not
///   say which version the project runs;
/// - another Bundler lock of the project lists its version (an Appraisal
///   gemfile, a `BUNDLE_GEMFILE` matrix): with one `BUNDLE_PATH` for all
///   of them, a run under that gemfile loads the copy. Such a lock is read
///   leniently: one side of a merge conflict in it, or a line beside bytes
///   that are not UTF-8, is enough.
#[test]
fn a_copy_nothing_says_the_project_moved_off_is_still_patched() {
    let two_sources = format!(
        "{}GEM\n  remote: https://gems.example.com/\n  specs:\n    rack (3.1.0)\n\n",
        gem_section(&["rack (3.2.0)"])
    );
    let conflicted = "GEM\n  remote: https://rubygems.org/\n  specs:\n<<<<<<< HEAD\n    \
        rack (3.2.0)\n=======\n    rack (3.3.0)\n>>>>>>> topic\n\n";
    let moved = gem_section(&["rack (3.2.0)"]);
    let other_lock = format!(
        "{}PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n",
        gem_section(&["rack (3.1.0)"])
    );
    for (label, sections, beside) in [
        ("both versions listed", two_sources.as_str(), None),
        (
            "listed as a platform build",
            &*gem_section(&["rack (3.1.0-x86_64-linux)"]),
            None,
        ),
        (
            "the gem is not listed",
            &*gem_section(&["colorize (1.1.0)"]),
            None,
        ),
        ("a conflicted lock", conflicted, None),
        (
            "an Appraisal gemfile's lock",
            moved.as_str(),
            Some("gemfiles/rack_3_1.gemfile.lock"),
        ),
        (
            "a second gemfile's lock",
            moved.as_str(),
            Some("Gemfile.rack31.lock"),
        ),
        (
            "a second gems.rb's lock",
            moved.as_str(),
            Some("gems.rack31.locked"),
        ),
        (
            "a gemfile directory's lock",
            moved.as_str(),
            Some("gemfiles/rack_3_1/Gemfile.lock"),
        ),
        (
            "a spec gemfile's lock",
            moved.as_str(),
            Some("spec/gemfiles/rack_3_1.gemfile.lock"),
        ),
        (
            "a nested project's lock",
            moved.as_str(),
            Some("apps/api/Gemfile.lock"),
        ),
    ] {
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        write_lock_sections(&fx, sections);
        if let Some(rel) = beside {
            let path = fx.project.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &other_lock).unwrap();
        }

        let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "{label}: envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(env["summary"]["applied"], 1, "{label}: envelope: {env}");
        assert_eq!(
            std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
            patched_bytes(),
            "{label}"
        );
    }

    // Another lock that Bundler itself would refuse still keeps the copy.
    let conflicted_other = "GEM\n  remote: https://rubygems.org/\n  specs:\n<<<<<<< HEAD\n    \
        rack (3.1.0)\n=======\n    rack (3.3.0)\n>>>>>>> topic\n\n";
    let mut latin1 = b"GEM\n  remote: https://gems.example.com/caf\xe9/\n  specs:\n".to_vec();
    latin1.extend_from_slice(b"    rack (3.1.0)\n\nDEPENDENCIES\n  rack\n");
    for (label, other) in [
        ("a conflicted second lock", conflicted_other.as_bytes()),
        ("a second lock that is not UTF-8", latin1.as_slice()),
    ] {
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        write_lock_sections(&fx, &moved);
        std::fs::write(fx.project.path().join("Gemfile.next.lock"), other).unwrap();
        let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "{label}: envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(env["summary"]["applied"], 1, "{label}: envelope: {env}");
    }

    // A lock file of another tool beside the project's lists no gem, and a
    // lock an installed gem ships in the Bundler path is not one the
    // project runs under: the leftover copy is still left alone.
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_sections(&fx, &moved);
    std::fs::write(
        fx.project.path().join("yarn.lock"),
        "# yarn lockfile v1\n\n\nrack@3.1.0:\n  version \"3.1.0\"\n",
    )
    .unwrap();
    let shipped = fx.project.path().join("vendor/bundle/gems/rack-3.1.0");
    std::fs::write(shipped.join("Gemfile.lock"), &other_lock).unwrap();
    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        ORIGINAL
    );
}

/// With no path of the project's own, Bundler installs into the gem home
/// every project on the machine shares, and the contract counts every
/// copy there as the project's: a copy of a version the lock moved off is
/// still patched there, as before.
#[test]
fn a_shared_gem_home_copy_of_another_version_is_still_patched() {
    let fx = build_fixture(Store::SystemGems, Home::Installed, ORIGINAL, QUALIFIED_PURL);
    write_lock_sections(&fx, &gem_section(&["rack (3.2.0)"]));

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), patched_bytes());
}

/// The leftover copy an earlier release patched: `apply` does not touch
/// it again, and the `rollback` it names restores the copy and drops the
/// record. A copy nothing wrote is left as it is, and its record goes
/// too.
#[test]
fn rollback_restores_a_leftover_copy_of_a_replaced_version_and_drops_the_record() {
    let patched = patched_bytes();
    for (held, left) in [(patched.as_slice(), ORIGINAL), (ORIGINAL, ORIGINAL)] {
        let fx = build_fixture(
            Store::VendorBundle,
            Home::Installed,
            ORIGINAL,
            QUALIFIED_PURL,
        );
        write_lock_sections(&fx, &gem_section(&["rack (3.2.0)"]));
        let copy = fx.store_file.as_ref().unwrap();
        std::fs::write(copy, held).unwrap();

        let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
        assert!(find_other_project_skip(&env).is_some(), "envelope: {env}");
        assert_eq!(std::fs::read(copy).unwrap(), held, "envelope: {env}");

        let (code, stdout, stderr) = run_command(&fx, &["rollback", BASE_PURL], &["--json"]);
        let env = parse_env(&stdout);
        assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(std::fs::read(copy).unwrap(), left, "envelope: {env}");
        assert_eq!(manifest_purls(&fx), Vec::<String>::new(), "envelope: {env}");
    }
}

/// `vex` does not attest the patch on the leftover copy's account. The
/// copy holds the patched bytes here (a release with the defect wrote
/// them), and the code the project runs is the version the lock lists,
/// which nothing patched. On `main` this was `not_affected` for the old
/// version.
#[test]
fn vex_does_not_attest_a_patched_leftover_copy_of_a_replaced_version() {
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_sections(&fx, &gem_section(&["rack (3.2.0)"]));
    std::fs::write(fx.store_file.as_ref().unwrap(), patched_bytes()).unwrap();
    add_vulnerability(&fx);

    let (code, stdout, stderr) = run_command(&fx, &["vex"], &["--product", "pkg:gem/app@1.0.0"]);
    assert!(
        !stdout.contains("not_affected"),
        "vex attested a copy Bundler never loads (exit {code}).\
         \nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("omitting {QUALIFIED_PURL} from VEX")),
        "stderr:\n{stderr}"
    );

    // The control: the same tree under a lock that lists the copy's
    // version is attested.
    write_lock(&fx);
    let (code, stdout, stderr) = run_command(&fx, &["vex"], &["--product", "pkg:gem/app@1.0.0"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("not_affected"), "vex doc:\n{stdout}");
}

/// Another project's copy in a `gem env` home, of a version this project's
/// lock does not list while it lists another: the skip says whose the copy
/// is, and does not call it one this project's `bundle install` left.
#[test]
fn another_projects_copy_of_another_version_is_not_called_a_leftover() {
    let fx = build_fixture(
        Store::ExplicitEmpty,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_sections(&fx, &gem_section(&["rack (3.2.0)"]));

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
    let skip = find_other_project_skip(&env)
        .unwrap_or_else(|| panic!("the record must be a {OTHER_PROJECT} skip.\nenvelope: {env}"));
    let reason = skip["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("gem-env home copy at ")
            && reason.contains(
                "the project's lock resolves rack at 3.2.0, so the copy belongs to another \
                 project"
            ),
        "reason={reason}"
    );
    assert!(!reason.contains("moved off"), "reason={reason}");
}

/// `vex` and `apply --check` also read a `.bundle/config` path outside the
/// project, which `apply` refuses to write (#709). A leftover copy there
/// of a version the lock moved off is judged no more than one in the
/// project's own store: patched, it is not attested; unpatched, it is not
/// drift.
#[test]
fn a_leftover_copy_under_an_out_of_tree_bundle_path_is_not_judged() {
    let fx = build_fixture(Store::SystemGems, Home::Installed, ORIGINAL, QUALIFIED_PURL);
    std::fs::remove_dir_all(home_dir(&fx).join("gems").join("rack-3.1.0")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let copy = stage_copy(&outside.path().join("ruby").join("3.3.0"), ORIGINAL);
    let config = fx.project.path().join(".bundle");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config"),
        format!("---\nBUNDLE_PATH: \"{}\"\n", outside.path().display()),
    )
    .unwrap();
    add_vulnerability(&fx);
    write_lock_sections(&fx, &gem_section(&["rack (3.2.0)"]));

    let (code, stdout, stderr) = run_apply(&fx, &["--check"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("0 patches checked"), "stdout={stdout}");

    std::fs::write(&copy, patched_bytes()).unwrap();
    let (code, stdout, stderr) = run_command(&fx, &["vex"], &["--product", "pkg:gem/app@1.0.0"]);
    assert!(
        !stdout.contains("not_affected"),
        "vex attested a copy Bundler never loads (exit {code}).\
         \nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("omitting {QUALIFIED_PURL} from VEX")),
        "stderr:\n{stderr}"
    );
}

/// The project's own lock with a byte that is not UTF-8 (a `remote:` whose
/// path carries a Latin-1 name) still says which version the project runs:
/// its spec lines are ASCII. The leftover copy is left alone.
#[test]
fn a_lock_with_a_byte_that_is_not_utf8_still_names_the_replaced_version() {
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    let mut lock = b"PATH\n  remote: engines/caf\xe9\n  specs:\n    billing (0.1.0)\n\n".to_vec();
    lock.extend_from_slice(gem_section(&["rack (3.2.0)"]).as_bytes());
    lock.extend_from_slice(b"PLATFORMS\n  ruby\n\nDEPENDENCIES\n  billing!\n  rack\n");
    std::fs::write(fx.project.path().join("Gemfile.lock"), lock).unwrap();

    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
    assert_eq!(
        std::fs::read(fx.store_file.as_ref().unwrap()).unwrap(),
        ORIGINAL
    );
}

/// The search for another Bundler lock must not miss one and then drop a
/// copy: it goes through a symlinked directory, and when a directory
/// cannot be listed every copy stays.
#[test]
fn a_lock_behind_a_symlink_or_an_unreadable_directory_keeps_the_copy() {
    use std::os::unix::fs::PermissionsExt;
    let other_lock = format!(
        "{}PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n",
        gem_section(&["rack (3.1.0)"])
    );

    // `gemfiles` is a symlink to a directory outside the project.
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_sections(&fx, &gem_section(&["rack (3.2.0)"]));
    let shared = tempfile::tempdir().unwrap();
    std::fs::write(shared.path().join("rack_3_1.gemfile.lock"), &other_lock).unwrap();
    std::os::unix::fs::symlink(shared.path(), fx.project.path().join("gemfiles")).unwrap();
    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");

    // A directory that cannot be listed. Root lists it all the same, so
    // the case says nothing there.
    let fx = build_fixture(
        Store::VendorBundle,
        Home::Installed,
        ORIGINAL,
        QUALIFIED_PURL,
    );
    write_lock_sections(&fx, &gem_section(&["rack (3.2.0)"]));
    let closed = fx.project.path().join("gemfiles");
    std::fs::create_dir_all(&closed).unwrap();
    std::fs::write(closed.join("rack_3_1.gemfile.lock"), &other_lock).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let listable = std::fs::read_dir(&closed).is_ok();
    let (code, stdout, stderr) = run_apply(&fx, &["--json"]);
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    let env = parse_env(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    if !listable {
        assert_eq!(env["summary"]["applied"], 1, "envelope: {env}");
    }
}
