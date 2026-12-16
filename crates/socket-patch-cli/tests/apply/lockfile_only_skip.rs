//! `apply` on a manifest whose targeted packages the project lockfile
//! resolves but the package manager deliberately did not install on this
//! host (#403): a platform-gated optional dependency (`fsevents` on Linux,
//! `@esbuild/<os>-<cpu>`) or a devDependency under `npm ci --omit=dev`.
//!
//! The tree is in its correct end state, so such a purl is a calm
//! `skipped`/`package_not_installed` that never fails the run — the same
//! treatment `scan --mode agent` gives lockfile-only packages. A purl with NO
//! lock evidence still fails the all-miss run (the wrong-`--cwd` guard).

use std::path::Path;

use serde_json::json;

use super::apply_fixture::{
    index_js_patches, install_npm_pkg, run_apply, stage_blob, write_manifest, MM_AFTER, MM_BEFORE,
};
use crate::common::envelope::event_for;
use crate::common::{git_sha256, parse_json_envelope};

/// `.socket/manifest.json` holding one record per purl, with the after
/// blob staged so the offline source guard is never what fires.
fn write_patches(root: &Path, purls: &[&str]) {
    write_manifest(
        root,
        index_js_patches(purls, "40340340", MM_BEFORE, MM_AFTER),
    );
    stage_blob(root, &git_sha256(MM_AFTER), MM_AFTER);
}

/// npm v3 lock: `chokidar` installed, `fsevents` an `os: darwin` optional
/// dependency npm skips on every other host (never on disk here).
fn write_optional_skipped_project(root: &Path) {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "app", "version": "1.0.0", "dependencies": { "chokidar": "3.6.0" } }"#,
    )
    .unwrap();
    std::fs::write(
        root.join("package-lock.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": { "name": "app", "version": "1.0.0", "dependencies": { "chokidar": "3.6.0" } },
                "node_modules/chokidar": {
                    "version": "3.6.0",
                    "resolved": "https://registry.npmjs.org/chokidar/-/chokidar-3.6.0.tgz",
                    "optionalDependencies": { "fsevents": "~2.3.2" }
                },
                "node_modules/fsevents": {
                    "version": "2.3.3",
                    "resolved": "https://registry.npmjs.org/fsevents/-/fsevents-2.3.3.tgz",
                    "optional": true,
                    "os": ["darwin"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    install_npm_pkg(root, "chokidar", "3.6.0", Some(MM_BEFORE));
}

/// npm v3 lock after `npm ci --omit=dev`: `left-pad` (prod) installed,
/// `kind-of` (`dev: true`) resolved but not installed.
fn write_omit_dev_project(root: &Path) {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "od", "version": "1.0.0",
             "dependencies": { "left-pad": "1.3.0" },
             "devDependencies": { "kind-of": "6.0.3" } }"#,
    )
    .unwrap();
    std::fs::write(
        root.join("package-lock.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "od",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {
                    "name": "od", "version": "1.0.0",
                    "dependencies": { "left-pad": "1.3.0" },
                    "devDependencies": { "kind-of": "6.0.3" }
                },
                "node_modules/kind-of": {
                    "version": "6.0.3",
                    "resolved": "https://registry.npmjs.org/kind-of/-/kind-of-6.0.3.tgz",
                    "dev": true
                },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    install_npm_pkg(root, "left-pad", "1.3.0", Some(MM_BEFORE));
}

/// #403: the only manifest patch targets a platform-skipped optional
/// dependency. `apply` exits 0 with a calm `package_not_installed` skip.
#[test]
fn platform_skipped_optional_dependency_is_a_calm_skip() {
    let tmp = tempfile::tempdir().unwrap();
    write_optional_skipped_project(tmp.path());
    write_patches(tmp.path(), &["pkg:npm/fsevents@2.3.3"]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(
        code, 0,
        "lock-resolved, host-skipped package must not fail; {v}\n{stderr}"
    );
    assert_eq!(v["status"], "success", "{v}");
    let ev = event_for(&v, "pkg:npm/fsevents@2.3.3");
    assert_eq!(ev["action"], "skipped", "{ev}");
    assert_eq!(ev["errorCode"], "package_not_installed", "{ev}");

    // Human path: a note, never the exit-flipping error.
    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !stderr.contains("Error:"),
        "no error line for a calm skip; {stderr}"
    );
    assert!(
        stderr.contains("pkg:npm/fsevents@2.3.3") && stderr.contains("lockfile"),
        "the note names the purl and why it was skipped; {stderr}"
    );
}

/// #403: the hook-style `apply --silent` exits 0 and prints nothing.
#[test]
fn silent_apply_on_platform_skipped_optional_dependency_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    write_optional_skipped_project(tmp.path());
    write_patches(tmp.path(), &["pkg:npm/fsevents@2.3.3"]);

    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline", "--silent"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.trim().is_empty(),
        "--silent prints errors only; {stderr}"
    );
}

/// #403 (`npm ci --omit=dev`): the only patch is for a devDependency the
/// production install left out. Exit 0, calm skip.
#[test]
fn omitted_dev_dependency_is_a_calm_skip() {
    let tmp = tempfile::tempdir().unwrap();
    write_omit_dev_project(tmp.path());
    write_patches(tmp.path(), &["pkg:npm/kind-of@6.0.3"]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(
        code, 0,
        "omitted devDependency must not fail; {v}\n{stderr}"
    );
    assert_eq!(v["status"], "success", "{v}");
    let ev = event_for(&v, "pkg:npm/kind-of@6.0.3");
    assert_eq!(ev["action"], "skipped", "{ev}");
    assert_eq!(ev["errorCode"], "package_not_installed", "{ev}");
}

/// The lock npm 10.9.9 writes when the devDependency `host` ships
/// `left-pad@1.3.0` in its own tarball (`bundledDependencies`), after
/// `npm ci --omit=dev`: neither `host` nor its copy is installed. `own` is
/// the version of `left-pad` the project itself depends on and installs.
fn write_bundled_omit_dev_project(root: &Path, own: Option<&str>) {
    let own_dependency = own.map(|version| json!({ "left-pad": version }));
    let mut project = json!({
        "name": "app", "version": "1.0.0",
        "devDependencies": { "host": "file:host-1.0.0.tgz" }
    });
    if let Some(dependencies) = &own_dependency {
        project["dependencies"] = dependencies.clone();
    }
    std::fs::write(
        root.join("package.json"),
        serde_json::to_vec_pretty(&project).unwrap(),
    )
    .unwrap();
    let mut packages = json!({
        "": project,
        "node_modules/host": {
            "version": "1.0.0",
            "resolved": "file:host-1.0.0.tgz",
            "integrity": "sha512-q2kd8tM04zuXebB9bH8BF7YDulJA4nZNI9Ri7ydnoLok+oZTh/r/PKznDAC9U2J4kqPiYDzrHY5VeJNbbdTbPg==",
            "bundleDependencies": ["left-pad"],
            "dev": true,
            "dependencies": { "left-pad": "1.3.0" }
        },
        "node_modules/host/node_modules/left-pad": {
            "version": "1.3.0",
            "dev": true,
            "inBundle": true,
            "license": "WTFPL"
        }
    });
    if let Some(version) = own {
        packages["node_modules/left-pad"] = json!({
            "version": version,
            "resolved": format!("https://registry.npmjs.org/left-pad/-/left-pad-{version}.tgz"),
            "license": "WTFPL"
        });
        install_npm_pkg(root, "left-pad", version, Some(MM_BEFORE));
    }
    std::fs::write(
        root.join("package-lock.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": packages
        }))
        .unwrap(),
    )
    .unwrap();
}

const BUNDLED: &str = "pkg:npm/left-pad@1.3.0";

/// #2610: the patch is for a copy a devDependency bundles. The lock names
/// that copy (`inBundle: true`), so after `npm ci --omit=dev` the record
/// is lockfile-only like any other omitted devDependency: a calm skip,
/// though the project itself installs another version of the package.
/// It was called stale, with `scan --prune` as the remedy.
#[test]
fn a_copy_an_omitted_dev_dependency_bundles_is_a_calm_skip() {
    let tmp = tempfile::tempdir().unwrap();
    write_bundled_omit_dev_project(tmp.path(), Some("1.2.0"));
    write_patches(tmp.path(), &[BUNDLED]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    let ev = event_for(&v, BUNDLED);
    assert_eq!(ev["action"], "skipped", "{ev}");
    assert_eq!(
        ev["errorCode"], "package_not_installed",
        "package-lock.json resolves the bundled left-pad@1.3.0; {ev}"
    );

    for flags in [&["--offline"][..], &["--check"]] {
        let (code, stdout, stderr) = run_apply(tmp.path(), flags, &[]);
        assert_eq!(code, 0, "{flags:?}: {stdout}\n{stderr}");
        assert!(
            !stdout.contains("stale") && !stderr.contains("stale") && !stderr.contains("--prune"),
            "{flags:?}: the record is not stale, and nothing names the prune; \
             {stdout}\n{stderr}"
        );
    }
    let (_, _, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert!(
        stderr.contains(BUNDLED) && stderr.contains("resolved by the project lockfile"),
        "the note names the purl and why it was skipped; {stderr}"
    );
}

/// #2610: the same record where the project uses no other version of the
/// package. It failed the production install's `apply` with "matched no
/// installed package", where a nested copy that is not bundled is calm.
#[test]
fn a_bundled_copy_alone_does_not_fail_a_production_install() {
    let tmp = tempfile::tempdir().unwrap();
    write_bundled_omit_dev_project(tmp.path(), None);
    write_patches(tmp.path(), &[BUNDLED]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    let ev = event_for(&v, BUNDLED);
    assert_eq!(ev["action"], "skipped", "{ev}");
    assert_eq!(ev["errorCode"], "package_not_installed", "{ev}");

    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline", "--silent"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.trim().is_empty(), "{stderr}");
}

/// Control for the two above: once the lock no longer names the bundled
/// copy (the project dropped `host`), nothing resolves the record, and
/// another version in use makes it stale again.
#[test]
fn a_record_no_bundle_names_is_still_stale() {
    let tmp = tempfile::tempdir().unwrap();
    write_bundled_omit_dev_project(tmp.path(), Some("1.2.0"));
    let lock = tmp.path().join("package-lock.json");
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&lock).unwrap()).unwrap();
    let packages = doc["packages"].as_object_mut().unwrap();
    packages.remove("node_modules/host");
    packages.remove("node_modules/host/node_modules/left-pad");
    std::fs::write(&lock, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    write_patches(tmp.path(), &[BUNDLED]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(event_for(&v, BUNDLED)["errorCode"], "patch_stale", "{v}");
}

/// The bundled copy is a version the lock resolves like any other: a
/// record for another version of the package, which nothing installs or
/// locks, is stale by it, as it is under a lock that lists the bundled
/// copy as an entry of its own (Bun's).
#[test]
fn a_record_for_another_version_than_the_bundles_is_stale() {
    let tmp = tempfile::tempdir().unwrap();
    write_bundled_omit_dev_project(tmp.path(), None);
    write_patches(tmp.path(), &["pkg:npm/left-pad@1.0.0"]);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    let ev = event_for(&v, "pkg:npm/left-pad@1.0.0");
    assert_eq!(ev["errorCode"], "patch_stale", "{ev}");
    assert!(
        ev["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("the project lockfile resolves 1.3.0"),
        "{ev}"
    );
}

/// Control: a purl the lock does NOT resolve still fails the all-miss run,
/// and the error lists only that purl (the lock-resolved one is a skip).
#[test]
fn unresolved_purl_still_fails_alongside_a_lock_resolved_one() {
    let tmp = tempfile::tempdir().unwrap();
    write_optional_skipped_project(tmp.path());
    write_patches(
        tmp.path(),
        &["pkg:npm/fsevents@2.3.3", "pkg:npm/ghost@1.0.0"],
    );

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json"], &[]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(
        code, 1,
        "a purl with no lock evidence still fails; {v}\n{stderr}"
    );
    assert_eq!(v["status"], "partialFailure", "{v}");
    for purl in ["pkg:npm/fsevents@2.3.3", "pkg:npm/ghost@1.0.0"] {
        assert_eq!(
            event_for(&v, purl)["errorCode"],
            "package_not_installed",
            "{v}"
        );
    }

    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("Error: The targeted manifest patch matched no installed package:")
            && stderr.contains("  - pkg:npm/ghost@1.0.0"),
        "the error names the unresolved purl; {stderr}"
    );
    let error_block: String = stderr
        .lines()
        .skip_while(|l| !l.starts_with("Error:"))
        .take_while(|l| !l.starts_with("Check that"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !error_block.contains("fsevents"),
        "the lock-resolved purl is not part of the error; {stderr}"
    );
}

/// Control: with no lockfile at all (e.g. the wrong `--cwd`), the all-miss
/// run fails exactly as before.
#[test]
fn no_lockfile_all_miss_still_fails() {
    let tmp = tempfile::tempdir().unwrap();
    write_optional_skipped_project(tmp.path());
    std::fs::remove_file(tmp.path().join("package-lock.json")).unwrap();
    write_patches(tmp.path(), &["pkg:npm/fsevents@2.3.3"]);

    let (code, _stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("Error: The targeted manifest patch matched no installed package:"),
        "{stderr}"
    );
}

// ---- Cargo: lock-resolved but not fetched is NOT a calm skip (#616) ----
//
// A Cargo.lock entry with no unpacked source in `$CARGO_HOME/registry/src`
// was not deliberately left out: cargo simply has not fetched it yet (a
// fresh CI runner / clone, or a pruned `registry/src`). The next `cargo
// build` downloads or re-extracts it UNPATCHED, so `apply` must fail the
// all-miss run like 4.0.0 did, and tell the user to `cargo fetch` first.

const CARGO_PURL: &str = "pkg:cargo/cfg-if@1.0.0";

/// A binary crate locking `cfg-if 1.0.0` from crates.io.
fn write_cargo_project(root: &Path) {
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ncfg-if = \"=1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\n\
         version = 4\n\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"cfg-if\",\n]\n\n\
         [[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"baf1de4339761588bc0d7c0e2b9b9d4ab8c4fa8c1f6c2fb5b9a6e7c3a7d2b0e1\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
}

fn assert_cold_cargo_apply_fails(project: &Path, cargo_home: &Path) {
    let cargo_env = [("CARGO_HOME", cargo_home.to_str().unwrap())];
    let (code, stdout, stderr) = run_apply(project, &["--offline", "--json"], &cargo_env);
    let v = parse_json_envelope(&stdout);
    assert_eq!(
        code, 1,
        "an unfetched cargo crate must fail apply, not skip calmly; {v}\n{stderr}"
    );
    assert_eq!(v["status"], "partialFailure", "{v}");
    let ev = event_for(&v, CARGO_PURL);
    assert_eq!(ev["errorCode"], "package_not_installed", "{ev}");
    let detail = ev.to_string();
    assert!(
        detail.contains("cargo fetch") && !detail.contains("lockfile-only"),
        "the event must carry the cargo fetch remedy, not the calm lockfile-only detail; {ev}"
    );

    // Human path: the exit-flipping error plus the actionable remedy.
    let (code, _stdout, stderr) = run_apply(project, &["--offline"], &cargo_env);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("Error: The targeted manifest patch matched no installed package:")
            && stderr.contains(&format!("  - {CARGO_PURL}"))
            && stderr.contains("cargo fetch"),
        "the error names the crate and tells the user to run `cargo fetch`; {stderr}"
    );

    // `--silent` (the hook / CI shape) still prints the error and exits 1.
    let (code, _stdout, stderr) = run_apply(project, &["--offline", "--silent"], &cargo_env);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("cargo fetch"), "{stderr}");
}

/// #616: an empty `$CARGO_HOME` (fresh CI runner): the crate is locked but
/// was never downloaded.
#[test]
fn cargo_crate_on_cold_registry_cache_fails_with_fetch_remedy() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    write_cargo_project(&project);
    write_patches(&project, &[CARGO_PURL]);
    let cargo_home = tmp.path().join("cargo-home");
    std::fs::create_dir_all(&cargo_home).unwrap();

    assert_cold_cargo_apply_fails(&project, &cargo_home);
}

/// #616 pruned variant: the `.crate` archive is cached but `registry/src`
/// was pruned, so cargo re-extracts the pristine source on the next build.
#[test]
fn cargo_crate_with_pruned_registry_src_fails_with_fetch_remedy() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    write_cargo_project(&project);
    write_patches(&project, &[CARGO_PURL]);
    let cargo_home = tmp.path().join("cargo-home");
    let cache = cargo_home.join("registry/cache/index.crates.io-1949cf8c6b5b557f");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("cfg-if-1.0.0.crate"), b"not a real archive").unwrap();
    std::fs::create_dir_all(cargo_home.join("registry/src/index.crates.io-1949cf8c6b5b557f"))
        .unwrap();

    assert_cold_cargo_apply_fails(&project, &cargo_home);
}

// ---- PyPI: a pin spelled another way than the record (#2866) ----

const SIX: &str = "pkg:pypi/six@1.16.0";

/// The `site-packages` of the project's `.venv`.
fn six_site(root: &Path) -> std::path::PathBuf {
    root.join(".venv").join(if cfg!(windows) {
        "Lib/site-packages"
    } else {
        "lib/python3.11/site-packages"
    })
}

/// `apply --offline --json` reading the project's `.venv`, whatever
/// environment the shell that runs the suite has activated.
fn run_six_apply(root: &Path) -> (i32, String, String) {
    let venv = root.join(".venv");
    run_apply(
        root,
        &["--offline", "--json"],
        &[("VIRTUAL_ENV", venv.to_str().unwrap())],
    )
}

/// A Python project before its install: `requirements.txt` pins `six` as
/// `pin` spells it, an empty `.venv` keeps the crawl off the machine's
/// interpreter, and the manifest records a patch for `six@1.16.0`, the
/// spelling the registry publishes.
fn write_pinned_six_project(root: &Path, pin: &str) {
    std::fs::write(root.join("requirements.txt"), format!("six=={pin}\n")).unwrap();
    std::fs::create_dir_all(six_site(root)).unwrap();
    std::fs::write(root.join(".venv/pyvenv.cfg"), "version = 3.11.0\n").unwrap();
    write_manifest(
        root,
        json!({ SIX: super::apply_fixture::patch_record(
            "40340340-0000-4000-8000-000000002866",
            super::apply_fixture::one_file("six.py", MM_BEFORE, MM_AFTER),
        )}),
    );
    stage_blob(root, &git_sha256(MM_AFTER), MM_AFTER);
}

/// pip installs 1.16.0 for `six==1.16`, `==1.16.0.0` and `==01.16.0`, so
/// before the install each is the calm lockfile-only skip `six==1.16.0`
/// is: exit 0, never the all-miss failure that sends the user to check
/// `--cwd`.
#[test]
fn a_pypi_pin_under_another_spelling_is_a_calm_skip() {
    for pin in ["1.16.0", "1.16", "1.16.0.0", "01.16.0"] {
        let tmp = tempfile::tempdir().unwrap();
        write_pinned_six_project(tmp.path(), pin);

        let (code, stdout, stderr) = run_six_apply(tmp.path());
        let v = parse_json_envelope(&stdout);
        assert_eq!(code, 0, "six=={pin}: {v}\n{stderr}");
        assert_eq!(v["status"], "success", "six=={pin}: {v}");
        let ev = event_for(&v, SIX);
        assert_eq!(ev["action"], "skipped", "six=={pin}: {ev}");
        assert_eq!(ev["errorCode"], "package_not_installed", "six=={pin}: {ev}");
        assert!(ev.to_string().contains("lockfile-only"), "six=={pin}: {ev}");
    }
}

/// Control: a pin of another release is no lock evidence for the record.
/// It is the stale skip, not the lockfile-only one.
#[test]
fn a_pypi_pin_of_another_release_is_not_lockfile_only() {
    let tmp = tempfile::tempdir().unwrap();
    write_pinned_six_project(tmp.path(), "1.15.0");

    let (code, stdout, stderr) = run_six_apply(tmp.path());
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    let ev = event_for(&v, SIX);
    assert_eq!(ev["action"], "skipped", "{ev}");
    assert_eq!(ev["errorCode"], "patch_stale", "{ev}");
}

/// Install `six` in the project's `.venv` as its build spelled the
/// release: a `.dist-info` whose `METADATA` says `Version: <installed>`
/// and whose `RECORD` lists `six.py`, and the module at the record's
/// original bytes. Returns the `site-packages` and the `.dist-info`.
fn install_six(root: &Path, installed: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let site = six_site(root);
    let dist_info = site.join(format!("six-{installed}.dist-info"));
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        format!("Metadata-Version: 2.1\nName: six\nVersion: {installed}\n"),
    )
    .unwrap();
    std::fs::write(dist_info.join("INSTALLER"), "pip\n").unwrap();
    std::fs::write(
        dist_info.join("RECORD"),
        format!(
            "{}\nsix-{installed}.dist-info/METADATA,,\nsix-{installed}.dist-info/RECORD,,\n",
            record_row("six.py", MM_BEFORE)
        ),
    )
    .unwrap();
    std::fs::write(site.join("six.py"), MM_BEFORE).unwrap();
    (site, dist_info)
}

/// The `RECORD` row of `path` holding `content`.
fn record_row(path: &str, content: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let digest =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(content));
    format!("{path},sha256={digest},{}", content.len())
}

/// A copy whose metadata spells the release another way than the record
/// is that release (#2899). pip and uv write `Version: 2015.4.28` for
/// the sdist of a release the registry lists as `2015.04.28`, and a
/// record names the release as the registry does. `apply` patches the
/// copy and rewrites its `RECORD` row, `apply --check` reads it as
/// patched, and `rollback` restores it, whatever the pin says:
///
/// - a pin spelled as the record, where `apply` said "not installed on
///   this host (lockfile-only)" and exited 0 over the unpatched copy;
/// - a pin spelled as the copy (what `pip freeze` prints) and no pin at
///   all, where it exited 1 with `package_not_installed`.
#[test]
fn a_pypi_copy_installed_under_another_spelling_is_patched() {
    for (installed, pin) in [
        ("1.16", Some("1.16.0")),
        ("1.16", Some("1.16")),
        ("1.16", None),
        ("1.16.0.0", Some("1.16.0")),
        ("01.16.0", Some("1.16.0")),
    ] {
        let case = format!("installed {installed}, pin {pin:?}");
        let tmp = tempfile::tempdir().unwrap();
        write_pinned_six_project(tmp.path(), pin.unwrap_or("1.16.0"));
        if pin.is_none() {
            std::fs::remove_file(tmp.path().join("requirements.txt")).unwrap();
        }
        stage_blob(tmp.path(), &git_sha256(MM_BEFORE), MM_BEFORE);
        let (site, dist_info) = install_six(tmp.path(), installed);
        let record = || std::fs::read_to_string(dist_info.join("RECORD")).unwrap();

        let (code, stdout, stderr) = run_six_apply(tmp.path());
        let v = parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{case}: {v}\n{stderr}");
        assert_eq!(v["status"], "success", "{case}: {v}");
        let ev = event_for(&v, SIX);
        assert_eq!(ev["action"], "applied", "{case}: {ev}");
        assert_eq!(
            std::fs::read(site.join("six.py")).unwrap(),
            MM_AFTER,
            "{case}"
        );
        // The copy `apply` found is the one whose `RECORD` it rewrites.
        assert!(
            record().contains(&record_row("six.py", MM_AFTER)),
            "{case}: {}",
            record()
        );
        assert!(!stdout.contains("pypi_record_stale"), "{case}: {v}");

        let venv = tmp.path().join(".venv");
        let env = [("VIRTUAL_ENV", venv.to_str().unwrap())];
        let (code, stdout, stderr) =
            run_apply(tmp.path(), &["--check", "--offline", "--json"], &env);
        let v = parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{case}: {v}\n{stderr}");
        assert!(
            !stdout.contains("package_not_installed"),
            "{case}: check must read the copy, not skip it: {v}"
        );

        let (code, stdout, stderr) = crate::common::run_with_env(
            tmp.path(),
            &["rollback", "--yes", "--offline", "--json"],
            &env,
        );
        assert_eq!(code, 0, "{case}: {stdout}\n{stderr}");
        assert_eq!(
            std::fs::read(site.join("six.py")).unwrap(),
            MM_BEFORE,
            "{case}: {stdout}"
        );
        assert!(
            record().contains(&record_row("six.py", MM_BEFORE)),
            "{case}: {}",
            record()
        );
    }
}

/// A record can list a file inside the wheel's metadata directory, under
/// the name the wheel gives it (`six-1.16.0.dist-info/`). A copy whose
/// build named its own otherwise has no such directory, and a file the
/// record adds there would start a second one beside the copy's, with no
/// `METADATA`, which pip and the next crawl read as another distribution.
/// `apply` writes nothing of such a record and fails the run; the same
/// record over a copy whose directory is named as the wheel's is applied.
#[test]
fn a_pypi_record_does_not_start_a_second_metadata_directory() {
    for (installed, refused) in [("1.16", true), ("1.16.0", false)] {
        let tmp = tempfile::tempdir().unwrap();
        write_pinned_six_project(tmp.path(), "1.16.0");
        let notice: &[u8] = b"a notice\n";
        let mut files = super::apply_fixture::one_file("six.py", MM_BEFORE, MM_AFTER);
        files["six-1.16.0.dist-info/NOTICE"] =
            json!({ "beforeHash": "", "afterHash": git_sha256(notice) });
        write_manifest(
            tmp.path(),
            json!({ SIX: super::apply_fixture::patch_record(
                "40340340-0000-4000-8000-000000002899",
                files,
            )}),
        );
        stage_blob(tmp.path(), &git_sha256(MM_AFTER), MM_AFTER);
        stage_blob(tmp.path(), &git_sha256(notice), notice);
        let (site, _) = install_six(tmp.path(), installed);

        let (code, stdout, stderr) = run_six_apply(tmp.path());
        let v = parse_json_envelope(&stdout);
        let second = site.join("six-1.16.0.dist-info/NOTICE");
        if refused {
            assert_eq!(code, 1, "{installed}: {v}\n{stderr}");
            let ev = event_for(&v, SIX);
            assert_eq!(ev["action"], "failed", "{installed}: {ev}");
            assert!(
                ev.to_string()
                    .contains("has no six-1.16.0.dist-info directory"),
                "{installed}: {ev}"
            );
            assert!(!second.exists(), "{installed}: a second metadata directory");
            assert_eq!(std::fs::read(site.join("six.py")).unwrap(), MM_BEFORE);
        } else {
            assert_eq!(code, 0, "{installed}: {v}\n{stderr}");
            assert_eq!(std::fs::read(&second).unwrap(), notice, "{installed}");
            assert_eq!(std::fs::read(site.join("six.py")).unwrap(), MM_AFTER);
        }
    }
}

/// A local build is not its public release: `1.16.0+local` (the shape
/// of `torch==2.1` installed as `2.1.0+cu118`) is unequal to `1.16.0`
/// under PEP 440, so no copy matches the record and `apply` patches
/// nothing. Whether it should is a decision of its own (#2900). Under a
/// pin spelled unlike the record the run must not call the package "not
/// installed on this host" and exit 0 over an installed, unpatched copy:
/// it fails, as it does for any record no copy matched.
#[test]
fn a_pypi_local_build_is_not_lockfile_only() {
    let tmp = tempfile::tempdir().unwrap();
    write_pinned_six_project(tmp.path(), "1.16");
    let (site, _) = install_six(tmp.path(), "1.16.0+local");

    let (code, stdout, stderr) = run_six_apply(tmp.path());
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 1, "{v}\n{stderr}");
    let ev = event_for(&v, SIX);
    assert_eq!(ev["errorCode"], "package_not_installed", "{ev}");
    assert!(!ev.to_string().contains("lockfile-only"), "{ev}");
    assert_eq!(std::fs::read(site.join("six.py")).unwrap(), MM_BEFORE);
}
