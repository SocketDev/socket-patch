//! `apply` on a manifest that still records a patch for a version of a
//! package the project no longer uses: the project moved to another
//! version, and nothing pruned the record.
//!
//! The installed tree is in its correct end state, so the record is a
//! stale patch: a `skipped` event coded `patch_stale` that never fails the
//! run, a warning that names the version the project uses and the command
//! that removes the record, and a bucket of its own in the summary. A
//! record for a package the project shows no sign of still fails the
//! all-miss run (the wrong-`--cwd` guard).

use std::path::Path;

use serde_json::json;

use super::apply_fixture::{
    index_js_patches, install_npm_pkg, one_file, patch_record, run_apply, stage_blob,
    write_manifest, MM_AFTER, MM_BEFORE,
};
use crate::common::envelope::{event_for, events};
use crate::common::{git_sha256, parse_json_envelope, run_with_env};

const STALE: &str = "pkg:npm/widget@1.0.0";
const LIVE: &str = "pkg:npm/gadget@1.0.0";
const PRUNE: &str = "`socket-patch scan --prune`";

/// `.socket/manifest.json` holding one record per purl, with the after
/// blob staged so the offline source guard is never what fires.
fn write_patches(root: &Path, purls: &[&str]) {
    write_manifest(
        root,
        index_js_patches(purls, "57a1e000", MM_BEFORE, MM_AFTER),
    );
    stage_blob(root, &git_sha256(MM_AFTER), MM_AFTER);
}

/// A project that moved `widget` from 1.0.0 to 2.0.0: the lock resolves
/// 2.0.0 and 2.0.0 is installed. `gadget@1.0.0` is installed beside it.
fn write_moved_project(root: &Path, with_lock: bool) {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "app", "version": "1.0.0",
             "dependencies": { "widget": "2.0.0", "gadget": "1.0.0" } }"#,
    )
    .unwrap();
    if with_lock {
        std::fs::write(
            root.join("package-lock.json"),
            serde_json::to_vec_pretty(&json!({
                "name": "app",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": {
                        "name": "app", "version": "1.0.0",
                        "dependencies": { "widget": "2.0.0", "gadget": "1.0.0" }
                    },
                    "node_modules/gadget": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/gadget/-/gadget-1.0.0.tgz"
                    },
                    "node_modules/widget": {
                        "version": "2.0.0",
                        "resolved": "https://registry.npmjs.org/widget/-/widget-2.0.0.tgz"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
    }
    install_npm_pkg(root, "widget", "2.0.0", Some(MM_BEFORE));
    install_npm_pkg(root, "gadget", "1.0.0", Some(MM_BEFORE));
}

fn assert_stale_event(v: &serde_json::Value, found: &str) {
    let ev = event_for(v, STALE);
    assert_eq!(ev["action"], "skipped", "{ev}");
    assert_eq!(ev["errorCode"], "patch_stale", "{ev}");
    let reason = ev["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("The patch is for 1.0.0") && reason.contains(found),
        "the reason names both versions; {ev}"
    );
    assert!(reason.contains(PRUNE), "the reason names the remedy; {ev}");
}

/// The only manifest patch is stale and the lockfile says so. `apply`
/// exits 0 with a `patch_stale` skip: the run that used to fail every
/// install.
#[test]
fn a_stale_patch_alone_is_a_skip_and_the_run_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), true);
    write_patches(tmp.path(), &[STALE]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "a stale patch must not fail; {v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    assert_eq!(events(&v).len(), 1, "{v}");
    assert_stale_event(&v, "the project lockfile resolves 2.0.0");
    assert!(
        stderr.trim().is_empty(),
        "--json keeps the notice in the envelope; {stderr}"
    );

    // Human path: a warning that names the patch, the version in use and
    // the remedy, and never the exit-flipping error.
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("Error:"), "{stderr}");
    assert_eq!(
        stderr.trim(),
        "Warning: 1 manifest patch is stale (the project uses another version of the package; \
         skipped):\n  - pkg:npm/widget@1.0.0 (the project lockfile resolves 2.0.0)\n\
         Run `socket-patch scan --prune` to remove it from the manifest.",
        "{stderr}"
    );
    assert!(
        stdout.contains(
            "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 stale, 0 not found on \
             disk"
        ),
        "a stale patch is not counted as not found on disk; {stdout}"
    );
}

/// The hook shape, `apply --silent`: exit 0 and nothing printed.
#[test]
fn silent_apply_on_a_stale_patch_exits_zero_and_prints_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), true);
    write_patches(tmp.path(), &[STALE]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--silent"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.trim().is_empty(), "{stdout}");
    assert!(
        stderr.trim().is_empty(),
        "--silent prints errors only; {stderr}"
    );
}

/// A project with no lockfile: the installed tree is the evidence.
#[test]
fn an_installed_other_version_makes_the_patch_stale_without_a_lockfile() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), false);
    write_patches(tmp.path(), &[STALE]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    assert_stale_event(&v, "2.0.0 is installed");

    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("  - pkg:npm/widget@1.0.0 (2.0.0 is installed)"),
        "{stderr}"
    );
}

/// A stale patch beside a live one: the live patch is applied, the stale
/// one is its own skip, and the run succeeds.
#[test]
fn a_stale_patch_beside_a_live_one_does_not_change_the_run() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), true);
    write_patches(tmp.path(), &[STALE, LIVE]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    assert_eq!(event_for(&v, LIVE)["action"], "applied", "{v}");
    assert_stale_event(&v, "the project lockfile resolves 2.0.0");
    assert_eq!(
        std::fs::read(tmp.path().join("node_modules/gadget/index.js")).unwrap(),
        MM_AFTER
    );
    assert_eq!(
        std::fs::read(tmp.path().join("node_modules/widget/index.js")).unwrap(),
        MM_BEFORE,
        "the version the project uses is not the record's and stays as it is"
    );

    // A second, human run: the live patch is in place, the stale one is
    // still named, and the summary counts it apart.
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("Warning: 1 manifest patch is stale") && stderr.contains(PRUNE),
        "{stderr}"
    );
    assert!(
        !stderr.contains("had no matching installed package"),
        "a stale patch is not the not-installed warning; {stderr}"
    );
    assert!(
        stdout.contains(
            "Summary: 0 of 2 targeted patches applied, 1 already patched, 1 stale, 0 not found \
             on disk"
        ),
        "{stdout}"
    );

    // The dry run counts it apart too.
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--dry-run"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("  1 patch stale"), "{stdout}");
    assert!(!stdout.contains("not found on disk"), "{stdout}");
}

/// Control: a stale patch does not excuse a record the project shows no
/// sign of. The all-miss run still fails, and the error names only that
/// record.
#[test]
fn a_record_with_no_evidence_still_fails_beside_a_stale_one() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), true);
    write_patches(tmp.path(), &[STALE, "pkg:npm/ghost@1.0.0"]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 1, "{v}\n{stderr}");
    assert_eq!(v["status"], "partialFailure", "{v}");
    assert_eq!(
        event_for(&v, "pkg:npm/ghost@1.0.0")["errorCode"],
        "package_not_installed",
        "{v}"
    );
    assert_stale_event(&v, "the project lockfile resolves 2.0.0");

    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stderr}");
    let error_block: String = stderr
        .lines()
        .skip_while(|l| !l.starts_with("Error:"))
        .take_while(|l| !l.starts_with("Check that"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        error_block.contains("  - pkg:npm/ghost@1.0.0") && !error_block.contains("widget"),
        "the error names the record with no evidence only; {stderr}"
    );
    assert!(
        stderr.contains("Warning: 1 manifest patch is stale"),
        "the stale patch is still named; {stderr}"
    );
}

/// The remedy repeats the flags that pick the tree, so running it as
/// printed prunes the manifest this run read.
#[test]
fn the_remedy_is_scoped_to_the_project_the_run_read() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    write_moved_project(&project, true);
    write_patches(&project, &[STALE]);

    let (code, _stdout, stderr) = run_apply(
        tmp.path(),
        &["--offline", "--cwd", "app", "--ecosystems", "npm"],
        &[],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains(
            "Run `socket-patch scan --prune --cwd app --ecosystems npm` to remove it from the \
             manifest."
        ),
        "{stderr}"
    );
}

/// `apply --check` names a stale patch as stale, not as "not installed,
/// skipped" (which reads as a patch the next install brings back), and
/// still exits 0: `apply` skips it too, so it is no drift.
#[test]
fn check_reports_a_stale_patch_and_stays_in_sync() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), true);
    write_patches(tmp.path(), &[STALE]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--check"], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(
        stdout.trim(),
        "Patches are in sync (0 patches checked; 1 patch stale, skipped)."
    );
    assert!(
        stderr.contains("  - pkg:npm/widget@1.0.0 (the project lockfile resolves 2.0.0)")
            && stderr.contains(PRUNE),
        "{stderr}"
    );

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--check", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    assert_stale_event(&v, "the project lockfile resolves 2.0.0");

    // `--silent`: nothing, and still exit 0.
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--check", "--silent"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.trim().is_empty() && stderr.trim().is_empty());
}

/// A project in `dir` whose `package-lock.json` resolves `widget` at
/// `version`. Nothing is installed.
fn write_locked_widget_project(dir: &Path, version: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        format!(
            r#"{{ "name": "sub", "version": "1.0.0", "dependencies": {{ "widget": "{version}" }} }}"#
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("package-lock.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "sub",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {
                    "name": "sub", "version": "1.0.0",
                    "dependencies": { "widget": version }
                },
                "node_modules/widget": {
                    "version": version,
                    "resolved": format!("https://registry.npmjs.org/widget/-/widget-{version}.tgz")
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

/// One manifest at the root of a checkout with two projects below it and
/// no workspace: `app1` locks `widget@1.0.0` and is not installed yet,
/// `app2` has `widget@2.0.0` installed. The root manifest records the
/// patch for 1.0.0.
fn write_two_projects_below(root: &Path) {
    write_locked_widget_project(&root.join("app1"), "1.0.0");
    let app2 = root.join("app2");
    write_locked_widget_project(&app2, "2.0.0");
    install_npm_pkg(&app2, "widget", "2.0.0", Some(MM_BEFORE));
    write_patches(root, &[STALE]);
}

/// The copy the crawl finds in `app2` is another project's. `app1`'s lock
/// still resolves the record's version, so the record is not stale and no
/// run names the command that would delete it. It stays not installed:
/// the all-miss run fails and points at the install.
#[test]
fn a_lockfile_below_that_resolves_the_records_version_keeps_it_from_stale() {
    let tmp = tempfile::tempdir().unwrap();
    write_two_projects_below(tmp.path());

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    let ev = event_for(&v, STALE);
    assert_eq!(
        ev["errorCode"], "package_not_installed",
        "app1/package-lock.json resolves widget@1.0.0; {v}\n{stderr}"
    );
    assert_eq!(code, 1, "{v}\n{stderr}");
    assert_eq!(v["status"], "partialFailure", "{v}");

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        !stderr.contains("stale") && !stderr.contains("scan --prune"),
        "the remedy would delete a patch app1 needs; {stderr}"
    );
    assert!(
        stderr.contains("Error: The targeted manifest patch matched no installed package")
            && stderr.contains("Check that the packages are installed"),
        "{stderr}"
    );

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--check"], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(
        stdout.trim(),
        "Patches are in sync (0 patches checked; 1 patch not installed, skipped)."
    );
    assert!(!stderr.contains("stale"), "{stderr}");

    // Once app1 is installed the record is what patches it.
    install_npm_pkg(&tmp.path().join("app1"), "widget", "1.0.0", Some(MM_BEFORE));
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read(tmp.path().join("app1/node_modules/widget/index.js")).unwrap(),
        MM_AFTER
    );
}

/// The same when the root is a project with a lock of its own: its lock
/// resolves 2.0.0, and the lock of `functions/` below it resolves the
/// record's 1.0.0. The root's lock alone does not make the record stale.
#[test]
fn a_lockfile_below_outweighs_the_root_lockfile() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), true);
    write_locked_widget_project(&tmp.path().join("functions"), "1.0.0");
    write_patches(tmp.path(), &[STALE, LIVE]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(event_for(&v, LIVE)["action"], "applied", "{v}");
    assert_eq!(
        event_for(&v, STALE)["errorCode"],
        "package_not_installed",
        "functions/package-lock.json resolves widget@1.0.0; {v}"
    );

    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !stderr.contains("stale") && !stderr.contains("scan --prune"),
        "{stderr}"
    );
}

/// A project in `dir` whose `package-lock.json` names `widget` at
/// `version` only as the copy its devDependency `host` ships in its own
/// tarball (`inBundle: true`). Nothing is installed.
fn write_bundling_widget_project(dir: &Path, version: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let project = json!({
        "name": "sub", "version": "1.0.0",
        "devDependencies": { "host": "file:host-1.0.0.tgz" }
    });
    std::fs::write(
        dir.join("package.json"),
        serde_json::to_vec_pretty(&project).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.join("package-lock.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "sub",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": project,
                "node_modules/host": {
                    "version": "1.0.0",
                    "resolved": "file:host-1.0.0.tgz",
                    "bundleDependencies": ["widget"],
                    "dev": true,
                    "dependencies": { "widget": version }
                },
                "node_modules/host/node_modules/widget": {
                    "version": version,
                    "dev": true,
                    "inBundle": true
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

/// #2610: the lock of a project below counts a copy a dependency bundles
/// as it counts any other entry. `functions/`'s lock names `widget@1.0.0`
/// only inside `host`'s bundle, so the root's 2.0.0 does not make the
/// record stale and no run names the command that would delete it. It
/// stays not installed, as an entry of that lock which is not bundled
/// does, and once `functions/` is installed the record is what patches
/// the bundled copy.
#[test]
fn a_bundled_copy_a_lockfile_below_names_keeps_the_record_from_stale() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), true);
    let functions = tmp.path().join("functions");
    write_bundling_widget_project(&functions, "1.0.0");
    write_patches(tmp.path(), &[STALE, LIVE]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(event_for(&v, LIVE)["action"], "applied", "{v}");
    assert_eq!(
        event_for(&v, STALE)["errorCode"],
        "package_not_installed",
        "functions/package-lock.json names the bundled widget@1.0.0; {v}"
    );

    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !stderr.contains("stale") && !stderr.contains("scan --prune"),
        "{stderr}"
    );

    install_npm_pkg(&functions, "host", "1.0.0", None);
    let copy = install_npm_pkg(
        &functions.join("node_modules/host"),
        "widget",
        "1.0.0",
        Some(MM_BEFORE),
    );
    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(std::fs::read(copy).unwrap(), MM_AFTER);
}

/// Control: a lockfile below that resolves another version only is no
/// reason to keep the record. Every lockfile and the installed tree agree
/// that the checkout moved off 1.0.0.
#[test]
fn a_lockfile_below_at_another_version_leaves_the_patch_stale() {
    let tmp = tempfile::tempdir().unwrap();
    write_two_projects_below(tmp.path());
    write_locked_widget_project(&tmp.path().join("app1"), "3.0.0");

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_stale_event(&v, "2.0.0 is installed");
}

/// Control: a lockfile where the crawl never looks (a hidden directory, a
/// build directory) says nothing. A copy installed there is never patched
/// by a run from the root, so the record is of no use to it and stays
/// stale.
#[test]
fn a_lockfile_where_the_crawl_does_not_look_leaves_the_patch_stale() {
    for dir in [".github/actions/lint", "tmp/old"] {
        let tmp = tempfile::tempdir().unwrap();
        write_moved_project(tmp.path(), true);
        write_locked_widget_project(&tmp.path().join(dir), "1.0.0");
        write_patches(tmp.path(), &[STALE]);

        let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
        let v = parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{dir}: {v}\n{stderr}");
        assert_stale_event(&v, "the project lockfile resolves 2.0.0");
    }
}

/// Control: the lock a workspace member kept from before it joined the
/// workspace is one npm never reads. The member is installed from the
/// root's lock, which resolves 2.0.0, so the record is stale.
#[test]
fn a_workspace_members_leftover_lockfile_leaves_the_patch_stale() {
    let tmp = tempfile::tempdir().unwrap();
    write_moved_project(tmp.path(), true);
    std::fs::write(
        tmp.path().join("package.json"),
        r#"{ "name": "app", "version": "1.0.0", "workspaces": ["packages/*"],
             "dependencies": { "widget": "2.0.0", "gadget": "1.0.0" } }"#,
    )
    .unwrap();
    write_locked_widget_project(&tmp.path().join("packages/foo"), "1.0.0");
    write_patches(tmp.path(), &[STALE]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_stale_event(&v, "the project lockfile resolves 2.0.0");
}

const CRATE_STALE: &str = "pkg:cargo/gadget@1.0.0";
const CRATE_BEFORE: &[u8] = b"pub fn fmt() {}\n";
const CRATE_AFTER: &[u8] = b"pub fn fmt() {}\npub fn socket_patched() {}\n";

/// A Cargo project that moved `gadget` from 1.0.0 to 1.1.0, with a
/// project-local `CARGO_HOME` under `.cargo`. `old_copy` is what the
/// registry cache still holds of 1.0.0 (`None`: nothing). The manifest
/// still records the 1.0.0 patch. Returns the `CARGO_HOME` path.
fn write_moved_cargo_project(root: &Path, old_copy: Option<&[u8]>) -> String {
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ngadget = \"=1.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n          \"gadget\",\n]\n\n[[package]]\nname = \"gadget\"\nversion = \"1.1.0\"\nsource =          \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();

    let cargo_home = root.join(".cargo");
    let registry = cargo_home.join("registry/src/index.crates.io-test");
    let unpack = |version: &str, lib: &[u8]| {
        let dir = registry.join(format!("gadget-{version}"));
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"gadget\"\nversion = \"{version}\"\n"),
        )
        .unwrap();
        std::fs::write(dir.join("src/lib.rs"), lib).unwrap();
    };
    unpack("1.1.0", CRATE_BEFORE);
    if let Some(lib) = old_copy {
        unpack("1.0.0", lib);
    }

    write_manifest(
        root,
        json!({ CRATE_STALE: patch_record(
            "57a1e001-0000-4000-8000-000000000000",
            one_file("src/lib.rs", CRATE_BEFORE, CRATE_AFTER),
        ) }),
    );
    stage_blob(root, &git_sha256(CRATE_BEFORE), CRATE_BEFORE);
    stage_blob(root, &git_sha256(CRATE_AFTER), CRATE_AFTER);
    cargo_home.to_string_lossy().into_owned()
}

/// The registry cache is shared, so `scan --prune` keeps a record whose
/// old-version copy there is still patched. The notice names the command
/// that does clear it, `rollback`, and running it as printed restores the
/// copy and removes the record.
#[test]
fn a_stale_cargo_patch_whose_cache_copy_is_still_patched_names_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let cargo_home = write_moved_cargo_project(tmp.path(), Some(CRATE_AFTER));
    let env = [("CARGO_HOME", cargo_home.as_str())];

    let (code, _stdout, stderr) =
        run_apply(tmp.path(), &["--offline", "--ecosystems", "cargo"], &env);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        stderr.trim(),
        "Warning: 1 manifest patch is stale (the project uses another version of the package; \
         skipped):\n  - pkg:cargo/gadget@1.0.0 (the project lockfile resolves 1.1.0)\n\
         A copy of pkg:cargo/gadget@1.0.0 on this machine is still patched: run `socket-patch \
         rollback pkg:cargo/gadget@1.0.0 --ecosystems cargo` to restore it and remove the patch \
         from the manifest.",
        "{stderr}"
    );
    assert!(
        !stderr.contains("scan --prune"),
        "prune keeps this record, so it is not the remedy; {stderr}"
    );

    let (code, stdout, stderr) = run_apply(
        tmp.path(),
        &["--offline", "--ecosystems", "cargo", "--json"],
        &env,
    );
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    let ev = event_for(&v, CRATE_STALE);
    assert_eq!(ev["errorCode"], "patch_stale", "{ev}");
    let reason = ev["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("`socket-patch rollback pkg:cargo/gadget@1.0.0 --ecosystems cargo`")
            && !reason.contains("scan --prune"),
        "{ev}"
    );

    // The remedy as printed.
    let (code, stdout, stderr) = run_with_env(
        tmp.path(),
        &[
            "rollback",
            CRATE_STALE,
            "--ecosystems",
            "cargo",
            "--offline",
        ],
        &env,
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read(
            tmp.path()
                .join(".cargo/registry/src/index.crates.io-test/gadget-1.0.0/src/lib.rs")
        )
        .unwrap(),
        CRATE_BEFORE,
        "rollback restores the cache copy"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(tmp.path().join(".socket/manifest.json")).unwrap())
            .unwrap();
    assert!(
        manifest["patches"].get(CRATE_STALE).is_none(),
        "rollback removes the record; {manifest}"
    );
}

#[test]
fn a_shadowed_patched_registry_copy_needs_a_global_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let cargo_home = write_moved_cargo_project(root, Some(CRATE_AFTER));
    std::fs::create_dir(root.join("vendor")).unwrap();
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = 'vendored'\n[source.vendored]\ndirectory = 'vendor'\n",
    )
    .unwrap();

    let (code, stdout, stderr) = run_apply(
        root,
        &["--offline", "--check", "--json"],
        &[("CARGO_HOME", cargo_home.as_str())],
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let doc = parse_json_envelope(&stdout);
    let event = event_for(&doc, CRATE_STALE);
    assert_eq!(event["errorCode"], "patch_stale", "{event}");
    assert!(
        event["reason"]
            .as_str()
            .is_some_and(|s| s.contains("`socket-patch rollback pkg:cargo/gadget@1.0.0 -g`")),
        "{event}"
    );
}

/// The old copy in the cache is pristine, or gone: prune removes the
/// record, so prune is the remedy named.
#[test]
fn a_stale_cargo_patch_with_no_patched_copy_names_prune() {
    for old_copy in [Some(CRATE_BEFORE), None] {
        let tmp = tempfile::tempdir().unwrap();
        let cargo_home = write_moved_cargo_project(tmp.path(), old_copy);
        let env = [("CARGO_HOME", cargo_home.as_str())];

        let (code, _stdout, stderr) =
            run_apply(tmp.path(), &["--offline", "--ecosystems", "cargo"], &env);
        assert_eq!(code, 0, "{stderr}");
        assert!(
            stderr.contains("  - pkg:cargo/gadget@1.0.0 (the project lockfile resolves 1.1.0)")
                && stderr.contains(
                    "Run `socket-patch scan --prune --ecosystems cargo` to remove it from the \
                     manifest."
                )
                && !stderr.contains("rollback"),
            "old copy {old_copy:?}: {stderr}"
        );
    }
}

/// The Cargo registry cache is shared by every project on the machine,
/// so another version of the crate in it is not evidence that this
/// project moved: with no lockfile to say so, the record stays not
/// installed and the all-miss run still fails.
#[test]
fn another_version_in_a_shared_cache_is_not_evidence_without_a_lockfile() {
    let tmp = tempfile::tempdir().unwrap();
    let cargo_home = write_moved_cargo_project(tmp.path(), None);
    std::fs::remove_file(tmp.path().join("Cargo.lock")).unwrap();
    let env = [("CARGO_HOME", cargo_home.as_str())];

    let (code, stdout, stderr) = run_apply(
        tmp.path(),
        &["--offline", "--ecosystems", "cargo", "--json"],
        &env,
    );
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 1, "{v}\n{stderr}");
    assert_eq!(
        event_for(&v, CRATE_STALE)["errorCode"],
        "package_not_installed",
        "{v}"
    );
}

/// Control: only the npm crawl reads the projects below `--cwd`. A Cargo
/// run from the root patches the crates the root's lock resolves, so the
/// lock of a crate below it is no reason to keep the record.
#[test]
fn a_cargo_lockfile_below_leaves_the_patch_stale() {
    let tmp = tempfile::tempdir().unwrap();
    let cargo_home = write_moved_cargo_project(tmp.path(), None);
    let sub = tmp.path().join("sub");
    std::fs::create_dir_all(sub.join("src")).unwrap();
    std::fs::write(
        sub.join("Cargo.toml"),
        "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n\n[dependencies]\ngadget = \"=1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        sub.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"gadget\"\nversion = \"1.0.0\"\nsource = \
         \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \
         \"sub\"\nversion = \"0.1.0\"\ndependencies = [\n \"gadget\",\n]\n",
    )
    .unwrap();
    std::fs::write(sub.join("src/main.rs"), "fn main() {}\n").unwrap();
    let env = [("CARGO_HOME", cargo_home.as_str())];

    let (code, _stdout, stderr) =
        run_apply(tmp.path(), &["--offline", "--ecosystems", "cargo"], &env);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("  - pkg:cargo/gadget@1.0.0 (the project lockfile resolves 1.1.0)"),
        "{stderr}"
    );
}
