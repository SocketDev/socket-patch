//! Patch files committed under `.socket/blob/` (an older commit layout)
//! are used when `.socket/blobs/` lacks them.
//!
//! Such a project has every byte of its patch in the repository, but in a
//! folder the cache never looked in: each `apply` downloaded the files
//! again, and failed once the server no longer served that patch. The
//! fallback reads them where they are: `apply` works offline, writes
//! nothing under `.socket/`, and says where the files should live.
//! `repair` copies them into `.socket/blobs/`.

use std::path::Path;

use crate::apply_fixture::{
    index_js_patches, install_npm_pkg, one_file, patch_record, run_apply, write_manifest,
    write_root_package_json, MM_AFTER, MM_BEFORE,
};
use crate::common::envelope::{parse_json_envelope, warning_codes};
use crate::common::{git_sha256, run_with_env};

const PURL: &str = "pkg:npm/widget@1.0.0";

/// A project with `widget@1.0.0` installed unpatched and one manifest
/// patch for it, whose patched file is nowhere under `.socket/blobs/`.
/// Returns the installed `index.js`.
fn project(root: &Path) -> std::path::PathBuf {
    write_root_package_json(root);
    write_manifest(
        root,
        index_js_patches(&[PURL], "aaaaaaaa", MM_BEFORE, MM_AFTER),
    );
    install_npm_pkg(root, "widget", "1.0.0", Some(MM_BEFORE))
}

/// Put `content` at `.socket/blob/<hash>`: where the older layout kept it.
fn write_legacy_blob(root: &Path, hash: &str, content: &[u8]) -> std::path::PathBuf {
    let dir = root.join(".socket").join("blob");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(hash);
    std::fs::write(&path, content).unwrap();
    path
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// The patch applies with no network, from the legacy folder alone, and
/// `apply` leaves `.socket/` as it found it.
#[test]
fn apply_offline_uses_blobs_committed_to_the_legacy_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let index = project(tmp.path());
    let legacy = write_legacy_blob(tmp.path(), &git_sha256(MM_AFTER), MM_AFTER);
    let socket_before = entries(&tmp.path().join(".socket"));

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), MM_AFTER);
    assert!(
        stderr.contains(
            "Warning: read 1 patch file from `.socket/blob/`; socket-patch keeps patch files \
             in `.socket/blobs/`. Run `socket-patch repair` to copy them there, then commit \
             `.socket/blobs/`. A project set up this long ago may hold patches that have \
             since been replaced: `socket-patch scan` updates them"
        ),
        "the run says where the files belong: {stderr}"
    );
    // Read-only against `.socket/`: nothing copied, moved or left behind.
    assert_eq!(entries(&tmp.path().join(".socket")), socket_before);
    assert!(entries(&tmp.path().join(".socket").join("blobs")).is_empty());
    assert_eq!(std::fs::read(&legacy).unwrap(), MM_AFTER);

    // A second run finds the package patched and still needs no network.
    let (code, _, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
}

/// Online, a run that finds every file in the legacy folder asks the
/// server for nothing.
#[tokio::test]
async fn apply_online_does_not_download_what_the_legacy_folder_holds() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let tmp = tempfile::tempdir().unwrap();
    let index = project(tmp.path());
    write_legacy_blob(tmp.path(), &git_sha256(MM_AFTER), MM_AFTER);

    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(MM_AFTER.to_vec()))
        .mount(&mock)
        .await;
    let uri = mock.uri();
    let root = tmp.path().to_path_buf();
    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_apply(
            &root,
            &[],
            &[
                ("SOCKET_API_URL", uri.as_str()),
                ("SOCKET_API_TOKEN", "fake-token-for-test"),
                ("SOCKET_ORG_SLUG", "test-org"),
            ],
        )
    })
    .await
    .unwrap();
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), MM_AFTER);
    assert!(!stderr.contains("ownload"), "{stderr}");
    let blob_requests = mock
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().contains("/patches/blob/"))
        .count();
    assert_eq!(
        blob_requests, 0,
        "the legacy folder's blob is not a download"
    );
}

/// With one patch's file in the legacy folder and another's nowhere, the
/// run downloads only the second, and applies both.
#[tokio::test]
async fn apply_downloads_only_what_the_legacy_folder_lacks() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let other_after = b"module.exports = 'gadget, patched';\n";
    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_manifest(
        tmp.path(),
        serde_json::json!({
            PURL: patch_record(
                "aaaaaaaa-0000-4000-8000-000000000001",
                one_file("package/index.js", MM_BEFORE, MM_AFTER),
            ),
            "pkg:npm/gadget@1.0.0": patch_record(
                "aaaaaaaa-0000-4000-8000-000000000002",
                one_file("package/index.js", MM_BEFORE, other_after),
            ),
        }),
    );
    let widget = install_npm_pkg(tmp.path(), "widget", "1.0.0", Some(MM_BEFORE));
    let gadget = install_npm_pkg(tmp.path(), "gadget", "1.0.0", Some(MM_BEFORE));
    write_legacy_blob(tmp.path(), &git_sha256(MM_AFTER), MM_AFTER);

    // Every blob request is answered with the second patch's bytes: a
    // request for the first would fail its hash check, and is counted.
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(other_after.to_vec()))
        .mount(&mock)
        .await;
    let uri = mock.uri();
    let root = tmp.path().to_path_buf();
    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_apply(
            &root,
            &[],
            &[
                ("SOCKET_API_URL", uri.as_str()),
                ("SOCKET_API_TOKEN", "fake-token-for-test"),
                ("SOCKET_ORG_SLUG", "test-org"),
            ],
        )
    })
    .await
    .unwrap();
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(std::fs::read(&widget).unwrap(), MM_AFTER);
    assert_eq!(std::fs::read(&gadget).unwrap(), other_after);
    assert!(stderr.contains("Downloaded 1 blob"), "{stderr}");
    assert!(
        stderr.contains("read 1 patch file from `.socket/blob/`"),
        "{stderr}"
    );
    let blob_requests: Vec<String> = mock
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.path().to_string())
        .filter(|path| path.contains("/patches/blob/"))
        .collect();
    assert_eq!(
        blob_requests,
        [format!(
            "/v0/orgs/test-org/patches/blob/{}",
            git_sha256(other_after)
        )],
        "the legacy folder's blob is not a download"
    );
}

/// `--json` carries the advisory as a run warning; `--silent` prints
/// nothing for a run that succeeded.
#[test]
fn legacy_folder_advisory_is_a_run_warning_and_silent_mutes_it() {
    let tmp = tempfile::tempdir().unwrap();
    project(tmp.path());
    write_legacy_blob(tmp.path(), &git_sha256(MM_AFTER), MM_AFTER);

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--json", "--dry-run"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let env = parse_json_envelope(&stdout);
    assert!(
        warning_codes(&env).contains(&"legacy_blob_dir".to_string()),
        "{env:#}"
    );
    assert!(
        stderr.trim().is_empty(),
        "--json keeps stderr clean: {stderr}"
    );

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline", "--silent"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.trim().is_empty() && stderr.trim().is_empty(),
        "{stdout}{stderr}"
    );
}

/// A legacy file whose bytes are not the blob its name says is ignored:
/// the run behaves as if the folder were not there.
#[test]
fn corrupt_legacy_blob_is_ignored() {
    let tmp = tempfile::tempdir().unwrap();
    let index = project(tmp.path());
    write_legacy_blob(tmp.path(), &git_sha256(MM_AFTER), b"patched content\r\n");

    let (code, stdout, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("no local source"), "{stderr}");
    assert!(!stderr.contains(".socket/blob/"), "{stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), MM_BEFORE);
}

/// A link planted at the legacy entry, or in place of the folder, is not
/// followed: the read never leaves `.socket/`.
#[cfg(unix)]
#[test]
fn linked_legacy_entries_are_not_followed() {
    let outside = tempfile::tempdir().unwrap();
    let hash = git_sha256(MM_AFTER);
    std::fs::write(outside.path().join(&hash), MM_AFTER).unwrap();

    // The entry is a link.
    let tmp = tempfile::tempdir().unwrap();
    let index = project(tmp.path());
    let dir = tmp.path().join(".socket").join("blob");
    std::fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(outside.path().join(&hash), dir.join(&hash)).unwrap();
    let (code, _, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), MM_BEFORE);

    // The folder is a link.
    let tmp = tempfile::tempdir().unwrap();
    let index = project(tmp.path());
    std::os::unix::fs::symlink(outside.path(), tmp.path().join(".socket").join("blob")).unwrap();
    let (code, _, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), MM_BEFORE);
}

/// `repair` copies the legacy folder's files into `.socket/blobs/` (with
/// no network), leaves the legacy folder alone, and the next `apply` has
/// nothing to say about it.
#[test]
fn repair_copies_legacy_blobs_into_the_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let index = project(tmp.path());
    let hash = git_sha256(MM_AFTER);
    let legacy = write_legacy_blob(tmp.path(), &hash, MM_AFTER);
    let cached = tmp.path().join(".socket").join("blobs").join(&hash);

    // A dry run names the copy and makes none.
    let (code, stdout, stderr) =
        run_with_env(tmp.path(), &["repair", "--offline", "--dry-run"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("Would copy 1 blob from `.socket/blob/` to `.socket/blobs/`."),
        "{stdout}"
    );
    // Nothing was copied: nothing to commit, and not "all present" yet.
    assert!(
        !stdout.contains("Commit") && !stdout.contains("present locally"),
        "{stdout}"
    );
    assert!(!cached.exists());

    let (code, stdout, stderr) = run_with_env(tmp.path(), &["repair", "--offline"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains(
            "Copied 1 blob from `.socket/blob/` to `.socket/blobs/`. Commit `.socket/blobs/`; \
             `.socket/blob/` can then be deleted."
        ),
        "{stdout}"
    );
    assert_eq!(std::fs::read(&cached).unwrap(), MM_AFTER);
    assert_eq!(
        std::fs::read(&legacy).unwrap(),
        MM_AFTER,
        "the legacy folder is the user's: repair copies, it does not move"
    );

    let (code, _, stderr) = run_apply(tmp.path(), &["--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains(".socket/blob/"), "{stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), MM_AFTER);
}
