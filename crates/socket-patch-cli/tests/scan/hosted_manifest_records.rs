//! `scan --mode hosted` over a project that agent mode patched: a
//! `.socket/manifest.json` record that names another patch than the one the
//! run pins for its package is removed (`hosted_manifest_record_dropped`),
//! so the `socket-patch apply` of the project's install hook no longer
//! fails on a package the lockfile installs patched. A record of the
//! pinned patch itself, and everything else under `.socket/`, stays.

use std::path::{Path, PathBuf};

use wiremock::MockServer;

use crate::common;
use crate::hosted_fixture::*;

const DROPPED: &str = "hosted_manifest_record_dropped";
const CLEANUP_FAILED: &str = "hosted_manifest_cleanup_failed";

/// The patch the manifest records where the pin names another one: the
/// patch agent mode applied before [`UUID`] replaced it.
const REPLACED_UUID: &str = "33333333-3333-4333-8333-333333333333";
/// A package the manifest also patches and no hosted run pins.
const OTHER_PURL: &str = "pkg:npm/covgap-agent-only@2.0.0";
const OTHER_UUID: &str = "44444444-4444-4444-8444-444444444444";

/// The fixture's hosted URLs are on `patch.test`. A record goes only for a
/// pin the lockfile walk attests, and the walk counts a URL as a hosted
/// pin on Socket's patch server or the operator's: this names the
/// fixture's host as the operator's.
const ORIGIN: &[&str] = &["--patch-server-url", "https://patch.test"];

fn record(uuid: &str, after: &str) -> Value {
    json!({
        "uuid": uuid,
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": {
            "package/index.js": {
                "beforeHash": "a".repeat(64),
                "afterHash": after,
            }
        },
        "vulnerabilities": {},
        "description": "agent-mode fixture",
        "license": "MIT",
        "tier": "free",
    })
}

/// What agent mode left in `project`: a manifest holding `records`, and one
/// patch file under `.socket/blobs/`. Returns the manifest path.
fn write_agent_state(project: &Path, records: &[(&str, &str)]) -> PathBuf {
    let socket_dir = project.join(".socket");
    let mut patches = serde_json::Map::new();
    for (purl, uuid) in records {
        patches.insert((*purl).to_string(), record(uuid, &blob_hash()));
    }
    std::fs::create_dir_all(&socket_dir).unwrap();
    let path = socket_dir.join("manifest.json");
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&json!({ "patches": patches })).unwrap(),
    )
    .unwrap();
    common::write_blob(&socket_dir, &blob_hash(), BLOB);
    path
}

const BLOB: &[u8] = b"patched by agent mode\n";

fn blob_hash() -> String {
    common::git_sha256(BLOB)
}

fn manifest_of(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Every file under `root` (`node_modules` aside) with its bytes.
fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name != "node_modules") {
                    walk(root, &path, out);
                }
            } else {
                let rel = path.strip_prefix(root).unwrap();
                out.push((
                    rel.to_string_lossy().replace('\\', "/"),
                    std::fs::read(&path).unwrap(),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// The paths whose bytes differ between two [`tree`]s, added and removed
/// ones included.
fn changed(before: &[(String, Vec<u8>)], after: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut paths: Vec<String> = before
        .iter()
        .chain(after)
        .map(|(path, _)| path.clone())
        .collect();
    paths.sort();
    paths.dedup();
    let bytes = |tree: &[(String, Vec<u8>)], path: &str| {
        tree.iter()
            .find(|(p, _)| p == path)
            .map(|(_, bytes)| bytes.clone())
    };
    paths.retain(|path| bytes(before, path) != bytes(after, path));
    paths
}

async fn hosted_api() -> MockServer {
    let server = MockServer::start().await;
    mock_discovery(&server, PURL, UUID).await;
    mock_granted_reference(&server, UUID, PURL, HOSTED_URL).await;
    mock_view(&server, UUID, PURL).await;
    server
}

fn pinned(project: &Path) -> bool {
    std::fs::read_to_string(project.join("package-lock.json"))
        .unwrap()
        .contains(HOSTED_URL)
}

/// The record of a patch the pin replaced goes, with a warning that names
/// it and the file to commit. A record of a package the run does not pin,
/// the patch files and the lock file of the run are not touched.
#[tokio::test]
async fn hosted_scan_drops_the_record_of_the_package_it_pins() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let manifest = write_agent_state(root, &[(PURL, REPLACED_UUID), (OTHER_PURL, OTHER_UUID)]);
    let other_before = manifest_of(&manifest)["patches"][OTHER_PURL].clone();
    let before = tree(root);

    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(pinned(root), "{doc:#}");
    assert_eq!(hosted_pins(&doc).len(), 1, "{doc:#}");
    assert_eq!(
        warning_detail(&doc, DROPPED),
        format!(
            "1 manifest record removed from .socket/manifest.json, because the hosted pin for \
             it names another patch: {PURL}. Commit .socket/manifest.json with the lockfiles."
        )
    );
    let after = manifest_of(&manifest);
    assert_eq!(
        after["patches"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        [OTHER_PURL],
        "{after:#}"
    );
    assert_eq!(after["patches"][OTHER_PURL], other_before);
    assert_eq!(
        changed(&before, &tree(root)),
        [".npmrc", ".socket/manifest.json", "package-lock.json"],
        "the patch files and everything else stay"
    );

    // A second run has nothing left to remove, and says nothing.
    let settled = tree(root);
    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(!all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");
    assert_eq!(changed(&settled, &tree(root)), Vec::<String>::new());
}

/// The removal is the whole change to the manifest: a record that stays
/// and the top-level fields keep every value and their order, also the
/// ones a rewrite through the schema would normalize (an upper-case hash,
/// a `null` mode, an empty `setup`, fields this version does not know).
/// The Socket GitHub app accepts a manifest change from a hosted run only
/// when it removes records and changes nothing else.
#[tokio::test]
async fn the_manifest_change_is_a_removal_and_nothing_else() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let manifest = write_agent_state(root, &[(OTHER_PURL, OTHER_UUID), (PURL, REPLACED_UUID)]);
    let mut before = manifest_of(&manifest);
    let file = &mut before["patches"][OTHER_PURL]["files"]["package/index.js"];
    file["beforeHash"] = json!("A".repeat(64));
    file["mode"] = Value::Null;
    file["addedByAnotherWriter"] = json!(1);
    before["patches"][OTHER_PURL]["recordExtra"] = json!(true);
    before["topExtra"] = json!({ "kept": [1, 2] });
    before["setup"] = json!({});
    std::fs::write(&manifest, serde_json::to_string_pretty(&before).unwrap()).unwrap();

    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");

    let mut expected = before.clone();
    expected["patches"]
        .as_object_mut()
        .unwrap()
        .shift_remove(PURL);
    assert_eq!(
        std::fs::read_to_string(&manifest).unwrap(),
        serde_json::to_string_pretty(&expected).unwrap()
    );
}

/// A pin a build may bypass takes nothing over. npm 12 does not read a
/// shrinkwrap that has no `package-lock.json` beside it and installs the
/// package from the registry, so the record still has a copy to patch.
#[tokio::test]
async fn a_pin_only_a_shrinkwrap_holds_keeps_the_record() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    std::fs::rename(
        root.join("package-lock.json"),
        root.join("npm-shrinkwrap.json"),
    )
    .unwrap();
    let manifest = write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let before = std::fs::read(&manifest).unwrap();

    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(
        std::fs::read_to_string(root.join("npm-shrinkwrap.json"))
            .unwrap()
            .contains(HOSTED_URL),
        "{doc:#}"
    );
    assert!(!all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");
    assert_eq!(std::fs::read(&manifest).unwrap(), before);
}

/// A pin on a host the run does not count as a patch server is not one
/// the lockfile walk can attest (`list`, `rollback` and `vex` do not see
/// it either), so the record stays.
#[tokio::test]
async fn a_pin_the_lockfile_walk_does_not_read_keeps_the_record() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let manifest = write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let before = std::fs::read(&manifest).unwrap();

    let (code, doc) = scan_hosted_json(root, &server.uri(), &[], &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(pinned(root), "{doc:#}");
    assert!(!all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");
    assert_eq!(std::fs::read(&manifest).unwrap(), before);
}

/// Only the scanned project's own manifest is rewritten. A manifest named
/// with `--manifest-path` outside the project's `.socket/` may be shared
/// by several scanned projects, and a pin in one says nothing about the
/// copy another still patches from the record.
#[tokio::test]
async fn a_manifest_named_elsewhere_keeps_its_records() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let own = write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let shared = root.join("patches.json");
    std::fs::rename(&own, &shared).unwrap();
    let before = std::fs::read(&shared).unwrap();

    let shared_arg = shared.to_string_lossy().into_owned();
    let (code, doc) = scan_hosted_json(
        root,
        &server.uri(),
        &[ORIGIN[0], ORIGIN[1], "--manifest-path", &shared_arg],
        &[],
    );
    assert_eq!(code, 0, "{doc:#}");
    assert!(pinned(root), "{doc:#}");
    assert!(!all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");
    assert_eq!(std::fs::read(&shared).unwrap(), before);
}

/// A record of the very patch the run pins stays, byte for byte: `apply`
/// finds that patch in the installed copy, and it is the project's local
/// copy of the pinned patch's record.
#[tokio::test]
async fn a_record_of_the_pinned_patch_stays() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let manifest = write_agent_state(root, &[(PURL, UUID)]);
    let before = std::fs::read(&manifest).unwrap();

    for run in ["--dry-run", "wet"] {
        let extra: &[&str] = if run == "wet" {
            ORIGIN
        } else {
            &[run, ORIGIN[0], ORIGIN[1]]
        };
        let (code, doc) = scan_hosted_json(root, &server.uri(), extra, &[]);
        assert_eq!(code, 0, "{run}: {doc:#}");
        assert!(
            !all_codes(&doc).iter().any(|c| c == DROPPED),
            "{run}: {doc:#}"
        );
        assert_eq!(std::fs::read(&manifest).unwrap(), before, "{run}");
    }
    assert!(pinned(root));
}

/// A manifest that held nothing but the superseded record is left as an
/// empty manifest, not deleted, and the `apply` an install hook runs next
/// has nothing to do: exit 0 with no network.
#[tokio::test]
async fn an_emptied_manifest_stays_and_apply_has_nothing_to_do() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let manifest = write_agent_state(root, &[(PURL, REPLACED_UUID)]);

    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(pinned(root), "{doc:#}");
    assert!(
        warning_detail(&doc, DROPPED).ends_with(
            "The manifest holds no other patch, so `socket-patch apply` has nothing left to do \
             in this project."
        ),
        "{doc:#}"
    );
    assert_eq!(manifest_of(&manifest), json!({ "patches": {} }));

    let (code, stdout, stderr) = common::run_with_env(
        root,
        &["apply", "--offline", "--cwd", root.to_str().unwrap()],
        &[],
    );
    assert_eq!(code, 0, "stdout=\n{stdout}\nstderr=\n{stderr}");
}

/// A project an earlier hosted run already pinned, with the record still in
/// its manifest: the next hosted run finds the pin in place and removes the
/// record.
#[tokio::test]
async fn a_rescan_of_an_already_pinned_project_drops_the_leftover_record() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(pinned(root), "{doc:#}");
    let manifest = write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let before = tree(root);

    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");
    assert_eq!(manifest_of(&manifest), json!({ "patches": {} }));
    assert_eq!(changed(&before, &tree(root)), [".socket/manifest.json"]);

    // A dry run over the pinned project previews the same removal, in
    // words that hold for a pin already in place.
    write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let before = tree(root);
    let (code, doc) = scan_hosted_json(
        root,
        &server.uri(),
        &["--dry-run", ORIGIN[0], ORIGIN[1]],
        &[],
    );
    assert_eq!(code, 0, "{doc:#}");
    assert_eq!(
        warning_detail(&doc, DROPPED),
        format!(
            "1 manifest record would be removed from .socket/manifest.json, because the hosted \
             pin for it names another patch: {PURL}"
        )
    );
    assert_eq!(changed(&before, &tree(root)), Vec::<String>::new());
}

/// A dry run says what it would remove and writes nothing.
#[tokio::test]
async fn a_dry_run_previews_the_removal_and_writes_nothing() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let before = tree(root);

    let (code, doc) = scan_hosted_json(
        root,
        &server.uri(),
        &["--dry-run", ORIGIN[0], ORIGIN[1]],
        &[],
    );
    assert_eq!(code, 0, "{doc:#}");
    assert_eq!(
        warning_detail(&doc, DROPPED),
        format!(
            "1 manifest record would be removed from .socket/manifest.json, because the hosted \
             pin for it names another patch: {PURL}"
        )
    );
    assert_eq!(changed(&before, &tree(root)), Vec::<String>::new());
}

/// A package the run could not pin keeps its record: agent mode is still
/// what patches it.
#[tokio::test]
async fn a_package_the_run_does_not_pin_keeps_its_record() {
    let server = MockServer::start().await;
    mock_discovery(&server, PURL, UUID).await;
    // Granted, with no URL to pin.
    mock_reference_results(
        &server,
        json!({ UUID: { "status": "granted", "purl": PURL, "artifacts": [] } }),
    )
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let before = tree(root);

    let (_, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert!(!pinned(root), "{doc:#}");
    assert!(hosted_pins(&doc).is_empty(), "{doc:#}");
    assert!(!all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");
    assert_eq!(changed(&before, &tree(root)), Vec::<String>::new());
}

/// A manifest the run cannot read is left as it is and warned about; the
/// pin still lands and the run still succeeds.
#[tokio::test]
async fn an_unreadable_manifest_is_a_warning_and_keeps_its_bytes() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let manifest = root.join(".socket").join("manifest.json");
    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    std::fs::write(&manifest, "{ not a manifest").unwrap();

    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(pinned(root), "{doc:#}");
    assert!(
        warning_detail(&doc, CLEANUP_FAILED).starts_with("could not read .socket/manifest.json: "),
        "{doc:#}"
    );
    assert!(!all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");
    assert_eq!(
        std::fs::read_to_string(&manifest).unwrap(),
        "{ not a manifest"
    );
}

/// A manifest that is a symbolic link (one file several projects share)
/// keeps its records and stays a link: the atomic rewrite would replace the
/// link with a regular file and leave the records in its target.
#[cfg(unix)]
#[tokio::test]
async fn a_symlinked_manifest_is_a_warning_and_stays_a_link() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let manifest = write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let shared = root.join("shared-manifest.json");
    std::fs::rename(&manifest, &shared).unwrap();
    std::os::unix::fs::symlink("../shared-manifest.json", &manifest).unwrap();
    let before = std::fs::read(&shared).unwrap();

    let (code, doc) = scan_hosted_json(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "{doc:#}");
    assert!(pinned(root), "{doc:#}");
    assert_eq!(
        warning_detail(&doc, CLEANUP_FAILED),
        format!(
            ".socket/manifest.json is a symbolic link; the records of {PURL} were left in place"
        )
    );
    assert!(!all_codes(&doc).iter().any(|c| c == DROPPED), "{doc:#}");
    assert!(manifest.is_symlink());
    assert_eq!(std::fs::read(&shared).unwrap(), before);
}

/// The shape the Socket GitHub app runs: `--cwd` at the repository root
/// and the project as a PATH. The project's own manifest loses the record;
/// under the root, nothing changes but that file and the project's lock
/// wiring, and a root manifest that records the same package is left alone
/// (the root's lockfile pins nothing).
#[tokio::test]
async fn a_project_named_as_a_path_loses_the_record_in_its_own_manifest() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let project = root.join("services").join("api");
    std::fs::create_dir_all(&project).unwrap();
    write_npm_project(&project, NAME);
    let manifest = write_agent_state(&project, &[(PURL, REPLACED_UUID)]);
    let root_manifest = write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let root_manifest_before = std::fs::read(&root_manifest).unwrap();
    let before = tree(root);

    let (code, doc) = scan_hosted_json(
        root,
        &server.uri(),
        &[ORIGIN[0], ORIGIN[1], "--", "services/api"],
        &[],
    );
    assert_eq!(code, 0, "{doc:#}");
    assert!(pinned(&project), "{doc:#}");
    assert!(
        warning_detail(&doc, DROPPED).contains("removed from .socket/manifest.json,"),
        "named as the project sees it: {doc:#}"
    );
    // Like every file the run names.
    assert_eq!(
        doc["redirect"]["rewrittenFiles"],
        json!([".npmrc", "package-lock.json"]),
        "{doc:#}"
    );
    assert_eq!(manifest_of(&manifest), json!({ "patches": {} }));
    assert_eq!(std::fs::read(&root_manifest).unwrap(), root_manifest_before);
    assert_eq!(
        changed(&before, &tree(root)),
        [
            "services/api/.npmrc",
            "services/api/.socket/manifest.json",
            "services/api/package-lock.json",
        ]
    );
}

/// Human mode: the removal is a `Warning:` on stderr, `--silent` mutes it,
/// and the manifest is one of the files the next steps say to commit.
#[tokio::test]
async fn the_human_run_warns_and_names_the_manifest_among_the_files_to_commit() {
    let server = hosted_api().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    write_agent_state(root, &[(PURL, REPLACED_UUID), (OTHER_PURL, OTHER_UUID)]);

    let (code, stdout, stderr) = scan_hosted(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "stdout=\n{stdout}\nstderr=\n{stderr}");
    assert!(
        stderr.contains(&format!(
            "Warning: 1 manifest record removed from .socket/manifest.json, because the hosted \
             pin for it names another patch: {PURL}. Commit .socket/manifest.json with the \
             lockfiles."
        )),
        "stderr=\n{stderr}"
    );
    assert!(
        stdout.contains("Commit .socket/manifest.json, .npmrc, and package-lock.json to keep"),
        "stdout=\n{stdout}"
    );

    // A run that changes the manifest alone (the project is pinned
    // already) still says to commit it.
    write_agent_state(root, &[(PURL, REPLACED_UUID), (OTHER_PURL, OTHER_UUID)]);
    let (code, stdout, stderr) = scan_hosted(root, &server.uri(), ORIGIN, &[]);
    assert_eq!(code, 0, "stdout=\n{stdout}\nstderr=\n{stderr}");
    assert!(
        stdout.contains(
            "Next steps:\n  1. Commit .socket/manifest.json: this run removed 1 record from it.\n"
        ),
        "stdout=\n{stdout}"
    );
    assert!(!stdout.contains("  2. "), "stdout=\n{stdout}");

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_npm_project(root, NAME);
    let manifest = write_agent_state(root, &[(PURL, REPLACED_UUID)]);
    let (code, stdout, stderr) = scan_hosted(
        root,
        &server.uri(),
        &["--silent", ORIGIN[0], ORIGIN[1]],
        &[],
    );
    assert_eq!(code, 0, "stdout=\n{stdout}\nstderr=\n{stderr}");
    assert!(!stderr.contains("manifest record"), "stderr=\n{stderr}");
    assert_eq!(manifest_of(&manifest), json!({ "patches": {} }));
}
