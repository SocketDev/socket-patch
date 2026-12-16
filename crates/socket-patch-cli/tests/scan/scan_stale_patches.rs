//! `scan` over a project whose manifest still records a patch for a
//! version of a package the project no longer uses (a stale patch).
//!
//! A scan that does not prune names the record and the command that
//! removes it: before, it said "No patches available for installed
//! packages" and left the record for `apply` to fail on. `--json` carries
//! it as a `patch_stale` warning. A pruning scan removes the record and
//! has nothing to name; an agent scan leaves the naming to the apply it
//! runs, once.

use crate::common::envelope::parse_json_envelope;
use crate::scan_fixture::{
    mount_empty_batch, mount_one_patch_api, read_manifest, run_scan_agent, run_scan_api,
    seed_manifest, write_npm_package, write_root_package_json, MINIMIST,
};

use wiremock::MockServer;

const STALE: &str = "pkg:npm/widget@1.0.0";
const STALE_UUID: &str = "57a1e000-0000-4000-8000-000000000001";
const NOTICE: &str =
    "Warning: 1 manifest patch is stale (the project uses another version of the package; \
     skipped):";
const REMEDY: &str = "Run `socket-patch scan --prune` to remove it from the manifest.";

/// `widget@2.0.0` installed, and a manifest record for `widget@1.0.0`.
fn moved_project() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "widget", "2.0.0", b"before\n");
    seed_manifest(tmp.path(), &[(STALE, STALE_UUID)]);
    tmp
}

fn stale_warnings(v: &serde_json::Value) -> Vec<&str> {
    v["warnings"]
        .as_array()
        .map(|warnings| {
            warnings
                .iter()
                .filter(|w| w["code"] == "patch_stale")
                .filter_map(|w| w["detail"].as_str())
                .collect()
        })
        .unwrap_or_default()
}

/// A scan that finds nothing to patch still names the stale record and
/// how to remove it, on stderr; `--silent` keeps quiet.
#[tokio::test]
async fn a_scan_names_a_stale_record_and_the_remedy() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;
    let tmp = moved_project();

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("No patches available for installed packages."),
        "{stdout}"
    );
    assert!(
        stderr.contains(NOTICE)
            && stderr.contains("  - pkg:npm/widget@1.0.0 (the project uses 2.0.0)")
            && stderr.contains(REMEDY),
        "{stderr}"
    );
    // Naming it changes nothing: the record is still there.
    assert!(read_manifest(tmp.path())["patches"][STALE].is_object());

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--silent"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(!stderr.contains("stale"), "{stderr}");
}

/// `--json`: one `patch_stale` warning that names the record, the version
/// in use and the remedy. Never an event or a failure of the scan.
#[tokio::test]
async fn a_json_scan_carries_the_stale_record_as_a_warning() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;
    let tmp = moved_project();

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(v["status"], "success", "{v}");
    assert_eq!(
        stale_warnings(&v),
        [
            "pkg:npm/widget@1.0.0: The patch is for 1.0.0, but the project uses 2.0.0 (stale \
             patch); run `socket-patch scan --prune` to remove it from the manifest"
        ],
        "{v}"
    );
}

/// A project below the root whose `package-lock.json` resolves `widget`
/// at `version`, with nothing installed there.
fn write_project_below(root: &std::path::Path, version: &str) {
    let dir = root.join("app1");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        format!(
            r#"{{ "name": "app1", "version": "1.0.0", "dependencies": {{ "widget": "{version}" }} }}"#
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("package-lock.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "name": "app1",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {
                    "name": "app1", "version": "1.0.0",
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

/// The version the scan found installed is one project's. While the lock
/// of another project below the root resolves the record's version, the
/// scan does not call the record stale or name the command that deletes
/// it, on stderr or in the envelope.
#[tokio::test]
async fn a_scan_keeps_quiet_about_a_record_a_lockfile_below_resolves() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;
    let tmp = moved_project();
    write_project_below(tmp.path(), "1.0.0");

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        !stderr.contains("stale") && !stderr.contains("scan --prune"),
        "app1/package-lock.json resolves widget@1.0.0; {stderr}"
    );

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert!(stale_warnings(&v).is_empty(), "{v}");
}

/// Such a record is what patches app1 on its next install, so a pruning
/// scan keeps it, wet and dry. Once app1's lock moves on as well, nothing
/// in the checkout uses the version and the prune removes the record.
#[tokio::test]
async fn a_pruning_scan_keeps_a_record_a_lockfile_below_resolves() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;
    let tmp = moved_project();
    write_project_below(tmp.path(), "1.0.0");

    for flags in [
        &["--prune", "--dry-run"][..],
        &["--prune"],
        &["--sync", "--yes"],
    ] {
        let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), flags);
        assert_eq!(code, 0, "{flags:?}: {stdout}\n{stderr}");
        assert!(!stdout.contains("GC"), "{flags:?}: {stdout}");
        assert!(!stderr.contains("stale"), "{flags:?}: {stderr}");
        assert!(
            read_manifest(tmp.path())["patches"][STALE].is_object(),
            "{flags:?}: app1/package-lock.json resolves widget@1.0.0"
        );
    }

    write_project_below(tmp.path(), "2.0.0");
    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--prune"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("GC: pruned 1 manifest entry"), "{stdout}");
    assert!(read_manifest(tmp.path())["patches"][STALE].is_null());
}

#[tokio::test]
async fn a_nested_lock_keeps_every_variant_of_its_release_only() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;
    let tmp = moved_project();
    let variant = "pkg:npm/%77idget@1.0.0?artifact_id=second";
    let older = "pkg:npm/widget@0.9.0";
    seed_manifest(
        tmp.path(),
        &[
            (STALE, STALE_UUID),
            (variant, "57a1e000-0000-4000-8000-000000000002"),
            (older, "57a1e000-0000-4000-8000-000000000003"),
        ],
    );
    write_project_below(tmp.path(), "1.0.0");
    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--prune"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let manifest = read_manifest(tmp.path());
    assert!(manifest["patches"][STALE].is_object());
    assert!(manifest["patches"][variant].is_object());
    assert!(manifest["patches"][older].is_null());
}

/// The remedy does what the notice says: the record is gone, the scan
/// that removed it names nothing, and neither does the next one.
#[tokio::test]
async fn a_pruning_scan_removes_the_record_and_names_nothing() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;
    let tmp = moved_project();

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--prune"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(!stderr.contains("stale"), "{stderr}");
    assert!(stdout.contains("GC: pruned 1 manifest entry"), "{stdout}");
    assert!(read_manifest(tmp.path())["patches"][STALE].is_null());

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert!(stale_warnings(&v).is_empty(), "{v}");
}

/// An agent scan that patches something runs `apply` over the manifest:
/// the apply names the stale record, and the scan does not name it a
/// second time, on stderr or in the envelope. The run still succeeds.
#[tokio::test]
async fn an_agent_scan_names_a_stale_record_once() {
    let before = b"before\n";
    let mock = MockServer::start().await;
    mount_one_patch_api(&mock, MINIMIST, before).await;
    let tmp = moved_project();
    write_npm_package(tmp.path(), "minimist", "1.2.2", before);

    let (code, stdout, stderr) = run_scan_agent(tmp.path(), &mock.uri(), &["--json", "--yes"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(
        code, 0,
        "a stale record must not fail the scan; {v}\n{stderr}"
    );
    assert_eq!(v["status"], "success", "{v}");
    assert_eq!(
        std::fs::read(tmp.path().join("node_modules/minimist/index.js")).unwrap(),
        b"after\n"
    );
    let warnings = stale_warnings(&v);
    assert_eq!(warnings.len(), 1, "{v}");
    assert_eq!(
        warnings[0],
        "pkg:npm/widget@1.0.0: The patch is for 1.0.0, but 2.0.0 is installed (stale patch); \
         run `socket-patch scan --prune` to remove it from the manifest",
        "{v}"
    );
    // The selected patch is the run's only event for a patch: the stale
    // record is not one this run selected.
    assert!(
        v["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["purl"] != STALE),
        "{v}"
    );

    // The human run over the same tree (the patch is already in place):
    // one notice, from the apply.
    let (code, stdout, stderr) = run_scan_agent(tmp.path(), &mock.uri(), &["--yes"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(
        stderr.matches("manifest patch is stale").count(),
        1,
        "{stderr}"
    );
}

/// `scan --sync` applies and then prunes: the stale record is removed in
/// the same run, so nothing asks the user to remove it, on stderr or in
/// the envelope.
#[tokio::test]
async fn a_syncing_scan_prunes_the_record_without_asking_for_it() {
    let before = b"before\n";
    let mock = MockServer::start().await;
    mount_one_patch_api(&mock, MINIMIST, before).await;

    let tmp = moved_project();
    write_npm_package(tmp.path(), "minimist", "1.2.2", before);
    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--sync", "--yes"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(!stderr.contains("stale"), "{stderr}");
    assert!(!stderr.contains("scan --prune"), "{stderr}");
    let manifest = read_manifest(tmp.path());
    assert!(manifest["patches"][STALE].is_null(), "{manifest}");
    assert!(manifest["patches"][MINIMIST].is_object(), "{manifest}");

    let tmp = moved_project();
    write_npm_package(tmp.path(), "minimist", "1.2.2", before);
    let (code, stdout, stderr) =
        run_scan_api(tmp.path(), &mock.uri(), &["--sync", "--yes", "--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert!(stale_warnings(&v).is_empty(), "{v}");
    assert!(read_manifest(tmp.path())["patches"][STALE].is_null());
}

const BUNDLED: &str = "pkg:npm/left-pad@1.3.0";
const BUNDLED_UUID: &str = "26100000-0000-4000-8000-000000000001";

/// The lock npm 10.9.9 writes when the devDependency `host` ships
/// `left-pad@1.3.0` in its own tarball (`bundledDependencies`) and the
/// project itself uses `left-pad@1.2.0`. `with_host` is the lock before
/// the project drops `host`.
fn write_bundling_lock(root: &std::path::Path, with_host: bool) {
    let mut packages = serde_json::json!({
        "": {
            "name": "app", "version": "1.0.0",
            "dependencies": { "left-pad": "1.2.0" }
        },
        "node_modules/left-pad": {
            "version": "1.2.0",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.2.0.tgz",
            "license": "WTFPL"
        }
    });
    if with_host {
        packages[""]["devDependencies"] = serde_json::json!({ "host": "file:host-1.0.0.tgz" });
        packages["node_modules/host"] = serde_json::json!({
            "version": "1.0.0",
            "resolved": "file:host-1.0.0.tgz",
            "integrity": "sha512-q2kd8tM04zuXebB9bH8BF7YDulJA4nZNI9Ri7ydnoLok+oZTh/r/PKznDAC9U2J4kqPiYDzrHY5VeJNbbdTbPg==",
            "bundleDependencies": ["left-pad"],
            "dev": true,
            "dependencies": { "left-pad": "1.3.0" }
        });
        packages["node_modules/host/node_modules/left-pad"] = serde_json::json!({
            "version": "1.3.0",
            "dev": true,
            "inBundle": true,
            "license": "WTFPL"
        });
    }
    std::fs::write(
        root.join("package.json"),
        serde_json::to_vec_pretty(&packages[""]).unwrap(),
    )
    .unwrap();
    std::fs::write(
        root.join("package-lock.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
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

/// That project after `npm ci --omit=dev` (`left-pad@1.2.0` installed,
/// `host` and the copy it bundles left out), with a manifest record for
/// the bundled copy.
fn bundling_project() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    write_bundling_lock(tmp.path(), true);
    write_npm_package(tmp.path(), "left-pad", "1.2.0", b"before\n");
    seed_manifest(tmp.path(), &[(BUNDLED, BUNDLED_UUID)]);
    tmp
}

/// #2610: `package-lock.json` names the copy a dependency bundles, so the
/// record for it is not stale after a production install, whatever
/// version of the package the project itself installs: the scan names no
/// stale patch and no prune, on stderr or in the envelope.
#[tokio::test]
async fn a_scan_keeps_quiet_about_a_copy_a_dependency_bundles() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;
    let tmp = bundling_project();

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        !stderr.contains("stale") && !stderr.contains("scan --prune"),
        "package-lock.json resolves the bundled left-pad@1.3.0; {stderr}"
    );

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert!(stale_warnings(&v).is_empty(), "{v}");
}

/// #2610: such a record is what patches the bundled copy on the next full
/// install, so a pruning scan keeps it, wet and dry. Once the lock no
/// longer names the copy (the project dropped `host`), nothing uses the
/// version and the prune removes the record.
#[tokio::test]
async fn a_pruning_scan_keeps_a_record_of_a_copy_a_dependency_bundles() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;
    let tmp = bundling_project();

    for flags in [
        &["--prune", "--dry-run"][..],
        &["--prune"],
        &["--sync", "--yes"],
    ] {
        let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), flags);
        assert_eq!(code, 0, "{flags:?}: {stdout}\n{stderr}");
        assert!(!stdout.contains("GC"), "{flags:?}: {stdout}");
        assert!(!stderr.contains("stale"), "{flags:?}: {stderr}");
        assert!(
            read_manifest(tmp.path())["patches"][BUNDLED].is_object(),
            "{flags:?}: package-lock.json resolves the bundled left-pad@1.3.0"
        );
    }

    write_bundling_lock(tmp.path(), false);
    let (code, stdout, stderr) = run_scan_api(tmp.path(), &mock.uri(), &["--prune"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("GC: pruned 1 manifest entry"), "{stdout}");
    assert!(read_manifest(tmp.path())["patches"][BUNDLED].is_null());
}

const SIX: &str = "pkg:pypi/six@1.16.0";

/// A Python project before its install: `requirements.txt` pins `six` as
/// `pin` spells it, an empty `.venv` keeps the crawl off the machine's
/// interpreter, and the manifest records a patch for `six@1.16.0`, the
/// spelling the registry publishes.
fn pinned_six_project(pin: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("requirements.txt"), format!("six=={pin}\n")).unwrap();
    let venv = tmp.path().join(".venv");
    std::fs::create_dir_all(venv.join(if cfg!(windows) {
        "Lib/site-packages"
    } else {
        "lib/python3.11/site-packages"
    }))
    .unwrap();
    std::fs::write(venv.join("pyvenv.cfg"), "version = 3.11.0\n").unwrap();
    seed_manifest(tmp.path(), &[(SIX, STALE_UUID)]);
    tmp
}

/// pip installs 1.16.0 for `six==1.16`, `==1.16.0.0` and `==01.16.0`: the
/// pin and the record are one release (#2866). Before the install, a scan
/// does not call the record stale and a pruning scan keeps it, wet and
/// dry, as both do when the pin is spelled `1.16.0`. A pin of another
/// release is stale, and pruned.
#[tokio::test]
async fn a_pruning_scan_keeps_a_pypi_record_pinned_under_another_spelling() {
    let mock = MockServer::start().await;
    mount_empty_batch(&mock).await;

    for pin in ["1.16.0", "1.16", "1.16.0.0", "01.16.0"] {
        let tmp = pinned_six_project(pin);
        let (code, stdout, stderr) = run_scan_agent(tmp.path(), &mock.uri(), &["--json"]);
        let v = parse_json_envelope(&stdout);
        assert_eq!(code, 0, "six=={pin}: {v}\n{stderr}");
        assert!(stale_warnings(&v).is_empty(), "six=={pin}: {v}");

        for flags in [&["--prune", "--dry-run"][..], &["--prune", "--yes"]] {
            let (code, stdout, stderr) = run_scan_agent(tmp.path(), &mock.uri(), flags);
            assert_eq!(code, 0, "six=={pin} {flags:?}: {stdout}\n{stderr}");
            assert!(!stdout.contains("GC"), "six=={pin} {flags:?}: {stdout}");
            assert!(
                read_manifest(tmp.path())["patches"][SIX].is_object(),
                "six=={pin} {flags:?}: requirements.txt pins six 1.16.0"
            );
        }
    }

    let tmp = pinned_six_project("1.15.0");
    let (code, stdout, stderr) = run_scan_agent(tmp.path(), &mock.uri(), &["--json"]);
    let v = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{v}\n{stderr}");
    assert_eq!(stale_warnings(&v).len(), 1, "{v}");
    let (code, stdout, stderr) = run_scan_agent(tmp.path(), &mock.uri(), &["--prune", "--yes"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("GC: pruned 1 manifest entry"), "{stdout}");
    assert!(read_manifest(tmp.path())["patches"][SIX].is_null());
}
