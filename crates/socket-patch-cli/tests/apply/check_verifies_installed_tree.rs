//! `apply --check` verifies every manifest patch, not only Go redirects.
//!
//! Before, `--check` audited the committed Go `replace`-redirects and
//! nothing else, so on an npm (or any non-Go) agent project whose installed
//! files were unpatched it printed "No Go patch redirects to check." and
//! exited 0 — a permanent false green for the obvious "are we patched?" CI
//! gate (audit B27). It now runs the `vex` verifier over every installed
//! copy of each in-scope, non-vendored manifest patch.

use std::path::Path;

use serde_json::{json, Value};

use super::apply_fixture::{
    install_gem, install_npm_pkg, one_file, patch_record, stage_blob, write_manifest,
    write_root_package_json,
};
use crate::common::envelope::events;
use crate::common::{git_sha256, parse_json_envelope, run_with_env};

const PURL: &str = "pkg:npm/check-target@1.0.0";
const ORIGINAL: &[u8] = b"module.exports = 'vulnerable';\n";
const PATCHED: &[u8] = b"module.exports = 'patched';\n";

fn run_check(cwd: &Path, extra: &[&str]) -> (i32, String, String) {
    let mut argv = vec!["apply", "--check", "--offline"];
    argv.extend_from_slice(extra);
    run_with_env(cwd, &argv, &[])
}

/// An npm agent project: `.socket/manifest.json` patching
/// `node_modules/check-target/index.js` from [`ORIGINAL`] to [`PATCHED`];
/// the installed copy holds `installed` (`None`: not installed).
fn project(installed: Option<&[u8]>) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_root_package_json(root);
    write_manifest(
        root,
        json!({ PURL: patch_record(
            "27272727-2727-4272-8272-272727272727",
            one_file("index.js", ORIGINAL, PATCHED),
        )}),
    );
    if let Some(bytes) = installed {
        install_npm_pkg(root, "check-target", "1.0.0", Some(bytes));
    }
    tmp
}

/// The regression: an unpatched installed copy is drift (exit 1), in both
/// output modes, and `--check` writes nothing.
#[test]
fn check_fails_on_an_unpatched_npm_package() {
    let tmp = project(Some(ORIGINAL));
    let index = tmp.path().join("node_modules/check-target/index.js");

    let (code, stdout, stderr) = run_check(tmp.path(), &[]);
    assert_eq!(
        code, 1,
        "an unpatched tree is drift\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(stderr.contains("OUT OF SYNC"), "{stderr}");
    assert!(
        stderr.contains(&format!("{PURL}: patch not applied")),
        "the drift names the package: {stderr}"
    );
    assert_eq!(
        std::fs::read(&index).unwrap(),
        ORIGINAL,
        "--check never writes"
    );

    let (code, stdout, stderr) = run_check(tmp.path(), &["--json"]);
    assert_eq!(code, 1, "stderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    assert_eq!(env["status"], "partialFailure", "{env}");
    let failed: Vec<&Value> = events(&env)
        .iter()
        .filter(|e| e["action"] == "failed")
        .collect();
    assert_eq!(failed.len(), 1, "{env}");
    assert_eq!(failed[0]["purl"], PURL, "{env}");
    assert_eq!(failed[0]["errorCode"], "not_applied", "{env}");
}

/// Bytes that match neither hash are drift too (`apply` would overwrite
/// them), with their own code.
#[test]
fn check_fails_on_a_tampered_npm_package() {
    let tmp = project(Some(b"something else entirely\n"));
    let (code, stdout, stderr) = run_check(tmp.path(), &["--json"]);
    assert_eq!(code, 1, "stderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    assert!(
        events(&env)
            .iter()
            .any(|e| e["action"] == "failed" && e["errorCode"] == "hash_mismatch"),
        "{env}"
    );
}

/// A record with an empty `files` map offers nothing to hash, so an
/// installed copy of it is drift (`no_files`), never `already_patched`:
/// `apply` and `get` count such a record as failed, and `--check` exit 0
/// is the remediation attestation.
#[test]
fn check_fails_on_a_zero_file_record() {
    let tmp = project(Some(ORIGINAL));
    let path = tmp.path().join(".socket/manifest.json");
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    manifest["patches"][PURL]["files"] = json!({});
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();

    let (code, stdout, stderr) = run_check(tmp.path(), &["--json"]);
    assert_eq!(code, 1, "stdout={stdout}\nstderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    let evs = events(&env);
    assert!(
        evs.iter()
            .any(|e| e["action"] == "failed" && e["purl"] == PURL && e["errorCode"] == "no_files"),
        "{env}"
    );
    assert!(
        !evs.iter().any(|e| e["errorCode"] == "already_patched"),
        "{env}"
    );

    let (code, _stdout, stderr) = run_check(tmp.path(), &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("OUT OF SYNC"), "{stderr}");
}

/// Anti-vacuous half: the same project with the patch in place is in sync,
/// and says how many patches it checked.
#[test]
fn check_passes_on_a_patched_npm_package() {
    let tmp = project(Some(PATCHED));
    let (code, stdout, stderr) = run_check(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("Patches are in sync (1 patch checked)."),
        "{stdout}"
    );

    let (code, stdout, stderr) = run_check(tmp.path(), &["--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    assert_eq!(env["status"], "success", "{env}");
    let events = events(&env);
    assert_eq!(events.len(), 1, "{env}");
    assert_eq!(events[0]["action"], "skipped", "{env}");
    assert_eq!(events[0]["errorCode"], "already_patched", "{env}");
}

/// Add a record under `key` (any string) to the project's manifest.
fn add_record(root: &Path, key: &str) {
    let path = root.join(".socket/manifest.json");
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    manifest["patches"][key] = patch_record(
        "28282828-2828-4282-8282-282828282828",
        one_file("index.js", ORIGINAL, PATCHED),
    );
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
}

/// A record whose purl type has no crawler in this CLI is not verified, so
/// `--check` must not print the bare "in sync" over it: the line counts
/// what was left unchecked, the envelope carries a `skipped` /
/// `unsupported_ecosystem` event and a warning, and the exit stays 0 (a
/// newer CLI's ecosystem must not fail an older CLI's CI guard).
#[test]
fn check_says_which_records_it_could_not_check() {
    const SWIFT: &str = "pkg:swift/github.com/apple/swift-nio@2.60.0";
    let tmp = project(Some(PATCHED));
    add_record(tmp.path(), SWIFT);

    let (code, stdout, stderr) = run_check(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("1 patch not checked (unsupported ecosystem)"),
        "the result line counts the unchecked record: {stdout}"
    );
    assert!(
        !stdout.contains("Patches are in sync"),
        "not a blanket in-sync claim: {stdout}"
    );
    assert!(
        stderr.contains("Warning:") && stderr.contains(SWIFT),
        "the unchecked record is named: {stderr}"
    );

    let (code, stdout, stderr) = run_check(tmp.path(), &["--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    assert_eq!(env["status"], "success", "{env}");
    assert!(
        events(&env).iter().any(|e| e["action"] == "skipped"
            && e["errorCode"] == "unsupported_ecosystem"
            && e["purl"] == SWIFT),
        "{env}"
    );
    assert!(
        env["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|w| w["code"] == "unsupported_ecosystem")),
        "{env}"
    );

    // Only unsupported records: nothing was checked, and it says so
    // instead of "No patches to check." or "in sync".
    let path = tmp.path().join(".socket/manifest.json");
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    manifest["patches"].as_object_mut().unwrap().remove(PURL);
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
    let (code, stdout, stderr) = run_check(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        !stdout.contains("in sync") && !stdout.contains("No patches to check."),
        "{stdout}"
    );
    assert!(
        stdout.contains("No patches checked") && stdout.contains("unsupported ecosystem"),
        "{stdout}"
    );
}

/// A manifest key that is not a purl can never be verified: drift, exit 1.
#[test]
fn check_fails_a_manifest_key_that_is_not_a_purl() {
    let tmp = project(Some(PATCHED));
    add_record(tmp.path(), "check-target@1.0.0");

    let (code, stdout, stderr) = run_check(tmp.path(), &[]);
    assert_eq!(code, 1, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains("OUT OF SYNC")
            && stderr.contains("check-target@1.0.0")
            && stderr.contains("not a package URL"),
        "{stderr}"
    );

    let (code, stdout, stderr) = run_check(tmp.path(), &["--json"]);
    assert_eq!(code, 1, "stderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    assert!(
        events(&env).iter().any(|e| e["action"] == "failed"
            && e["errorCode"] == "invalid_purl"
            && e["purl"] == "check-target@1.0.0"),
        "{env}"
    );
}

/// A package with no installed copy is skipped — `apply` skips it too —
/// and the success line says so instead of a bare "in sync".
#[test]
fn check_skips_an_uninstalled_package_and_says_so() {
    let tmp = project(None);
    let (code, stdout, stderr) = run_check(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("1 patch not installed, skipped"),
        "{stdout}"
    );

    let (code, stdout, _) = run_check(tmp.path(), &["--json"]);
    assert_eq!(code, 0);
    let env = parse_json_envelope(stdout.trim());
    assert!(
        events(&env)
            .iter()
            .any(|e| e["action"] == "skipped" && e["errorCode"] == "package_not_installed"),
        "{env}"
    );
}

/// `--ecosystems` scopes the check exactly as it scopes `apply`.
#[test]
fn check_honors_the_ecosystems_filter() {
    let tmp = project(Some(ORIGINAL));
    let (code, stdout, stderr) = run_check(tmp.path(), &["--ecosystems", "pypi"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("No patches to check."), "{stdout}");
}

const GEM_BASE: &str = "pkg:gem/nokogiri@1.16.5";
const GEM_LINUX: &str = "pkg:gem/nokogiri@1.16.5?platform=x86_64-linux";
const GEM_ORIGINAL: &[u8] = b"module Nokogiri\n  VERSION = '1.16.5'\nend\n";
const GEM_PATCHED: &[u8] = b"module Nokogiri\n  VERSION = '1.16.5'\nend\n# SOCKET-PATCH\n";

/// A gem project whose manifest keys the patch by a QUALIFIED purl (a
/// release variant, the normal form for gem and PyPI patches); the
/// installed `lib/nokogiri.rb` holds `installed`.
fn gem_project(installed: &[u8]) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("Gemfile"), b"source 'https://rubygems.org'\n").unwrap();
    let file = install_gem(root, "nokogiri-1.16.5", "lib/nokogiri.rb", installed);
    // `<ruby>/gems/<leaf>/lib/nokogiri.rb` -> `<ruby>/specifications`.
    let ruby_dir = file.ancestors().nth(4).unwrap();
    std::fs::create_dir_all(ruby_dir.join("specifications")).unwrap();
    write_manifest(
        root,
        json!({ GEM_LINUX: patch_record(
            "41414141-4141-4141-8141-414141414141",
            one_file("lib/nokogiri.rb", GEM_ORIGINAL, GEM_PATCHED),
        )}),
    );
    stage_blob(root, &git_sha256(GEM_PATCHED), GEM_PATCHED);
    tmp
}

/// The release-variant false green: an installed copy of a qualified
/// purl whose bytes match neither of the variant's hashes is drift
/// (`no_matching_variant`, exit 1) — `apply` fails the same copy with
/// "no matching variant found" — never "not installed, skipped".
#[test]
fn check_fails_on_a_qualified_gem_matching_no_variant() {
    let tmp = gem_project(b"# foreign bytes\n");
    let (code, stdout, stderr) = run_check(tmp.path(), &["--json", "--ecosystems", "gem"]);
    assert_eq!(code, 1, "stdout={stdout}\nstderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    assert!(
        events(&env).iter().any(|e| e["action"] == "failed"
            && e["purl"] == GEM_BASE
            && e["errorCode"] == "no_matching_variant"),
        "{env}"
    );
    // The installed mismatch is not also reported as not installed.
    assert!(
        !events(&env)
            .iter()
            .any(|e| e["errorCode"] == "package_not_installed"),
        "{env}"
    );

    // Parity: `apply` exits 1 on the same tree.
    let (code, stdout, stderr) = run_with_env(
        tmp.path(),
        &["apply", "--offline", "--ecosystems", "gem"],
        &[],
    );
    assert_eq!(code, 1, "stdout={stdout}\nstderr={stderr}");
}

/// The same qualified variant judged on its own copy: unpatched is
/// `not_applied` drift, patched is in sync.
#[test]
fn check_judges_a_qualified_gem_on_its_own_copy() {
    let tmp = gem_project(GEM_ORIGINAL);
    let (code, stdout, stderr) = run_check(tmp.path(), &["--json", "--ecosystems", "gem"]);
    assert_eq!(code, 1, "stdout={stdout}\nstderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    assert!(
        events(&env).iter().any(|e| e["action"] == "failed"
            && e["purl"] == GEM_LINUX
            && e["errorCode"] == "not_applied"),
        "{env}"
    );

    let tmp = gem_project(GEM_PATCHED);
    let (code, stdout, stderr) = run_check(tmp.path(), &["--ecosystems", "gem"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("Patches are in sync (1 patch checked)."),
        "{stdout}"
    );
}

/// A `.bundle/config` `BUNDLE_PATH` the containment guard refuses (it
/// resolves outside the project) is still where Bundler loads gems from.
/// A patched decoy copy under the in-project `vendor/bundle` store must
/// not hide the unpatched copy in that refused root: `--check` is drift.
#[test]
fn check_fails_on_an_unpatched_copy_in_a_refused_bundle_path() {
    let tmp = gem_project(GEM_PATCHED);
    let outside = tempfile::tempdir().unwrap();
    let loaded = outside
        .path()
        .join("ruby/3.4.0/gems/nokogiri-1.16.5/lib/nokogiri.rb");
    std::fs::create_dir_all(loaded.parent().unwrap()).unwrap();
    std::fs::write(&loaded, GEM_ORIGINAL).unwrap();
    std::fs::create_dir_all(outside.path().join("ruby/3.4.0/specifications")).unwrap();
    std::fs::create_dir_all(tmp.path().join(".bundle")).unwrap();
    std::fs::write(
        tmp.path().join(".bundle/config"),
        format!(
            "---\nBUNDLE_PATH: {}\n",
            serde_json::to_string(&outside.path().to_string_lossy()).unwrap()
        ),
    )
    .unwrap();

    let (code, stdout, stderr) = run_check(tmp.path(), &["--json", "--ecosystems", "gem"]);
    assert_eq!(code, 1, "stdout={stdout}\nstderr={stderr}");
    let env = parse_json_envelope(stdout.trim());
    assert!(
        events(&env).iter().any(|e| e["action"] == "failed"
            && e["purl"] == GEM_LINUX
            && e["errorCode"] == "not_applied"),
        "{env}"
    );
    // The refused root is only read: the loaded copy stays unpatched.
    assert_eq!(std::fs::read(&loaded).unwrap(), GEM_ORIGINAL);
}

/// The `Run \`socket-patch …\`` remedy that ends a human drift report, as
/// argv (without the leading `socket-patch`). Undoes the quoting
/// `ui::shell_word` applies (POSIX `'…'`, Windows `"…"`).
fn printed_remedy(stderr: &str) -> Vec<String> {
    let line = stderr
        .lines()
        .find(|l| l.starts_with("Run `socket-patch "))
        .unwrap_or_else(|| panic!("no remedy line in {stderr}"));
    let command = line
        .strip_prefix("Run `socket-patch ")
        .and_then(|rest| rest.split_once('`'))
        .map(|(command, _)| command)
        .unwrap();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut in_word = false;
    for c in command.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                in_word = true;
            }
            (None, ' ') => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            (None, c) => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(word);
    }
    words
}

/// Run `remedy` (+ `--offline`) as printed, then re-check with `check`.
fn run_remedy_then_check(cwd: &Path, remedy: &[String], check: &[&str]) -> (i32, String) {
    let mut argv: Vec<&str> = remedy.iter().map(String::as_str).collect();
    argv.push("--offline");
    let (code, stdout, stderr) = run_with_env(cwd, &argv, &[]);
    assert_eq!(
        code, 0,
        "the printed remedy runs\nstdout={stdout}\nstderr={stderr}"
    );
    let (code, _stdout, stderr) = run_check(cwd, check);
    (code, stderr)
}

/// Stores the patched bytes as the after-hash blob, so `apply --offline`
/// can heal the tree.
/// #1219: a `--cwd` check's remedy keeps `--cwd`. Before, it said plain
/// `socket-patch apply`, which from the parent dir found no manifest,
/// exited 0 and left the project unpatched.
#[test]
fn check_remedy_keeps_cwd_and_heals_the_checked_tree() {
    let tmp = project(Some(ORIGINAL));
    stage_blob(tmp.path(), &git_sha256(PATCHED), PATCHED);
    let parent = tmp.path().parent().unwrap();
    let dir = tmp.path().file_name().unwrap().to_str().unwrap();

    let (code, stdout, stderr) = run_check(parent, &["--cwd", dir]);
    assert_eq!(code, 1, "drift\nstdout={stdout}\nstderr={stderr}");
    let remedy = printed_remedy(&stderr);
    assert_eq!(remedy, ["apply", "--cwd", dir], "{stderr}");

    let (code, stderr) = run_remedy_then_check(parent, &remedy, &["--cwd", dir]);
    assert_eq!(code, 0, "the remedy healed the checked tree: {stderr}");
    assert_eq!(
        std::fs::read(tmp.path().join("node_modules/check-target/index.js")).unwrap(),
        PATCHED
    );
}

/// #1219: a `--global-prefix` check's remedy keeps the prefix (quoted when
/// it holds a space). Before, plain `socket-patch apply` patched the cwd
/// project, reported the patch as not found and exited 0.
#[test]
fn check_remedy_keeps_global_prefix_and_heals_the_checked_tree() {
    let tmp = project(None);
    stage_blob(tmp.path(), &git_sha256(PATCHED), PATCHED);
    let prefix = tmp.path().join("global lib").join("node_modules");
    let index = prefix.join("check-target/index.js");
    std::fs::create_dir_all(index.parent().unwrap()).unwrap();
    std::fs::write(
        prefix.join("check-target/package.json"),
        r#"{ "name": "check-target", "version": "1.0.0" }"#,
    )
    .unwrap();
    std::fs::write(&index, ORIGINAL).unwrap();
    let prefix_arg = prefix.to_str().unwrap();

    let (code, stdout, stderr) = run_check(tmp.path(), &["--global-prefix", prefix_arg]);
    assert_eq!(code, 1, "drift\nstdout={stdout}\nstderr={stderr}");
    let remedy = printed_remedy(&stderr);
    assert_eq!(remedy, ["apply", "--global-prefix", prefix_arg], "{stderr}");

    let (code, stderr) =
        run_remedy_then_check(tmp.path(), &remedy, &["--global-prefix", prefix_arg]);
    assert_eq!(code, 0, "the remedy healed the checked tree: {stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), PATCHED);
}

/// #2353: pnpm keeps a store entry it no longer uses (pnpm 7 to 11 for up
/// to 7 days, pnpm 12 until `pnpm prune`), with nothing linking to it. Such
/// an entry is no installed copy for `--check`, as for `vex`: the copy the
/// importer links decides. A patched linked copy is in sync beside an
/// unlinked entry of another peer set that holds the original bytes, and
/// an unpatched linked copy is drift beside a patched unlinked one.
///
/// Every link below the project counts, also one in a `node_modules`
/// that no lockfile names and that leads to the entry through another
/// package: a directory that left the workspace still loads what its
/// links lead to, so the original bytes there are drift until that
/// `node_modules` is gone.
#[cfg(unix)]
#[test]
fn check_judges_the_pnpm_store_entry_the_install_links() {
    for (linked_bytes, unlinked_bytes, in_sync) in
        [(PATCHED, ORIGINAL, true), (ORIGINAL, PATCHED, false)]
    {
        let tmp = project(None);
        let nm = tmp.path().join("node_modules");
        let store = nm.join(".pnpm");
        let linked = "check-target@1.0.0_peer@2.0.0";
        for (entry, bytes) in [
            (linked, linked_bytes),
            ("check-target@1.0.0_peer@1.0.0", unlinked_bytes),
        ] {
            let pkg = store.join(entry).join("node_modules/check-target");
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(
                pkg.join("package.json"),
                r#"{ "name": "check-target", "version": "1.0.0" }"#,
            )
            .unwrap();
            std::fs::write(pkg.join("index.js"), bytes).unwrap();
        }
        // What the install records beside the packages (pnpm 12.25.1).
        std::fs::write(
            nm.join(".modules.yaml"),
            r#"{"hoistedDependencies":{},"hoistPattern":["*"],"layoutVersion":5,"nodeLinker":"isolated","packageManager":"pnpm@12.25.1","publicHoistPattern":[],"virtualStoreDir":".pnpm"}"#,
        )
        .unwrap();
        std::fs::write(
            store.join("lock.yaml"),
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      \
             check-target:\n        specifier: 1.0.0\n        version: 1.0.0(peer@2.0.0)\n\n\
             packages:\n\n  check-target@1.0.0:\n    resolution: {integrity: sha512-x}\n\n\
             snapshots:\n\n  check-target@1.0.0(peer@2.0.0): {}\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            format!(".pnpm/{linked}/node_modules/check-target"),
            nm.join("check-target"),
        )
        .unwrap();

        let check = |in_sync: bool, what: &str| {
            let (code, stdout, stderr) = run_check(tmp.path(), &["--json"]);
            let env = parse_json_envelope(stdout.trim());
            if in_sync {
                assert_eq!(code, 0, "{what}: {env}\n{stderr}");
            } else {
                assert_eq!(code, 1, "{what}: {env}\n{stderr}");
                assert!(
                    events(&env).iter().any(|e| e["action"] == "failed"
                        && e["purl"] == PURL
                        && e["errorCode"] == "not_applied"),
                    "{what}: {env}"
                );
            }
        };
        check(in_sync, "the copy the importer links decides");
        if !in_sync {
            continue;
        }

        // `tools/x` is no importer of the lockfile, and its `dep` reaches
        // the entry that holds the original bytes.
        let dep = store.join("dep@1.0.0/node_modules");
        std::fs::create_dir_all(dep.join("dep")).unwrap();
        std::fs::write(
            dep.join("dep/package.json"),
            r#"{ "name": "dep", "version": "1.0.0" }"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../../check-target@1.0.0_peer@1.0.0/node_modules/check-target",
            dep.join("check-target"),
        )
        .unwrap();
        let stray = tmp.path().join("tools/x/node_modules");
        std::fs::create_dir_all(&stray).unwrap();
        std::os::unix::fs::symlink(
            "../../../node_modules/.pnpm/dep@1.0.0/node_modules/dep",
            stray.join("dep"),
        )
        .unwrap();
        check(false, "tools/x loads the original copy through dep");
        std::fs::remove_dir_all(&stray).unwrap();
        check(true, "nothing reaches the original copy any more");
    }
}

/// #2353: a run from inside a workspace member reads the links of the
/// whole project that holds the store, not of the member alone. The
/// member's manifest patches `check-target`, and the member links the
/// patched entry; the entry of another peer set holds the original bytes
/// with nothing linking to it, so the member is in sync. A link to that
/// entry from `vendor/` at the workspace root, outside the member, is a
/// way to load it, and is drift until it is gone.
#[cfg(unix)]
#[test]
fn check_from_a_workspace_member_reads_the_links_of_the_whole_project() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_root_package_json(root);
    let member = root.join("packages/a");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::write(
        member.join("package.json"),
        r#"{ "name": "a", "version": "1.0.0", "dependencies": { "check-target": "1.0.0" } }"#,
    )
    .unwrap();
    write_manifest(
        &member,
        json!({ PURL: patch_record(
            "28282828-2828-4282-8282-282828282828",
            one_file("index.js", ORIGINAL, PATCHED),
        )}),
    );
    let nm = root.join("node_modules");
    let store = nm.join(".pnpm");
    let (linked, unlinked) = (
        "check-target@1.0.0_peer@2.0.0",
        "check-target@1.0.0_peer@1.0.0",
    );
    for (entry, bytes) in [(linked, PATCHED), (unlinked, ORIGINAL)] {
        let pkg = store.join(entry).join("node_modules/check-target");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            r#"{ "name": "check-target", "version": "1.0.0" }"#,
        )
        .unwrap();
        std::fs::write(pkg.join("index.js"), bytes).unwrap();
    }
    // What the install records beside the packages (pnpm 12.25.1).
    std::fs::write(
        nm.join(".modules.yaml"),
        r#"{"hoistedDependencies":{},"hoistPattern":["*"],"layoutVersion":5,"nodeLinker":"isolated","packageManager":"pnpm@12.25.1","publicHoistPattern":[],"virtualStoreDir":".pnpm"}"#,
    )
    .unwrap();
    std::fs::write(
        store.join("lock.yaml"),
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/a:\n    dependencies:\n      \
         check-target:\n        specifier: 1.0.0\n        version: 1.0.0(peer@2.0.0)\n\n\
         packages:\n\n  check-target@1.0.0:\n    resolution: {integrity: sha512-x}\n\n\
         snapshots:\n\n  check-target@1.0.0(peer@2.0.0): {}\n",
    )
    .unwrap();
    std::fs::create_dir_all(member.join("node_modules")).unwrap();
    std::os::unix::fs::symlink(
        format!("../../../node_modules/.pnpm/{linked}/node_modules/check-target"),
        member.join("node_modules/check-target"),
    )
    .unwrap();

    let check = |in_sync: bool, what: &str| {
        let (code, stdout, stderr) = run_check(&member, &["--json"]);
        let env = parse_json_envelope(stdout.trim());
        if in_sync {
            assert_eq!(code, 0, "{what}: {env}\n{stderr}");
        } else {
            assert_eq!(code, 1, "{what}: {env}\n{stderr}");
            assert!(
                events(&env).iter().any(|e| e["action"] == "failed"
                    && e["purl"] == PURL
                    && e["errorCode"] == "not_applied"),
                "{what}: {env}"
            );
        }
    };
    check(
        true,
        "nothing links the entry that holds the original bytes",
    );

    let stray = root.join("vendor/check-target");
    std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(
        format!("../node_modules/.pnpm/{unlinked}/node_modules/check-target"),
        &stray,
    )
    .unwrap();
    check(
        false,
        "vendor/ at the workspace root loads the original copy",
    );
    std::fs::remove_file(&stray).unwrap();
    check(true, "the link is gone");

    // The member's own link decides as before.
    std::fs::write(
        store
            .join(linked)
            .join("node_modules/check-target/index.js"),
        ORIGINAL,
    )
    .unwrap();
    check(false, "the copy the member links holds the original bytes");
}
