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
    index_js_patches, install_npm_pkg, run_apply, write_manifest, write_root_package_json,
    MM_AFTER, MM_BEFORE,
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
             in `.socket/blobs/`. Run `socket-patch repair` to copy them there"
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

/// Online, a run that finds every file in the legacy folder downloads
/// nothing: it succeeds against an endpoint that refuses every request.
#[test]
fn apply_online_does_not_download_what_the_legacy_folder_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let index = project(tmp.path());
    write_legacy_blob(tmp.path(), &git_sha256(MM_AFTER), MM_AFTER);

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("http://127.0.0.1:{port}");
    let token = format!("sktsec_{}_api", "x".repeat(44));
    let (code, stdout, stderr) = run_apply(
        tmp.path(),
        &[
            "--api-url",
            &url,
            "--proxy-url",
            &url,
            "--api-token",
            &token,
            "--org",
            "test-org",
        ],
        &[],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(std::fs::read(&index).unwrap(), MM_AFTER);
    assert!(!stderr.contains("Downloaded"), "{stderr}");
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
    assert!(!cached.exists());

    let (code, stdout, stderr) = run_with_env(tmp.path(), &["repair", "--offline"], &[]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("Copied 1 blob from `.socket/blob/` to `.socket/blobs/`."),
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
