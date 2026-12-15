//! Integration tests for `repair` / `gc` against pre-populated `.socket/`
//! fixtures. Most tests run fully offline (`--offline`), exercising the
//! cleanup paths — manifest read, orphan-blob detection, archive cleanup,
//! dry-run preview, JSON envelope output; the online fetch arm is covered
//! against a wiremock API (see "Online fetch path" below).

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::common::{binary, git_sha256, hermetic_command};

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_SLUG: &str = "test-org";

/// A `socket-patch` command rooted at `cwd` with every ambient `SOCKET_*`
/// env var scrubbed (`hermetic_command`), so every assertion exercises the flag/argv path and
/// nothing the ambient environment happened to leak in:
///   * an ambient `SOCKET_OFFLINE` would make every `--offline` test pass even
///     if the `--offline` *flag* path regressed (the binary would be offline
///     for the wrong reason);
///   * `SOCKET_MANIFEST_PATH` / `SOCKET_CWD` could point the binary at a
///     different manifest than the fixture each test writes, so the
///     manifest-not-found / override assertions would be meaningless;
///   * `SOCKET_DOWNLOAD_ONLY` / `SOCKET_DRY_RUN`
///     could flip the cleanup-vs-download branch out from under the test.
///
/// Scrubbing is by prefix, not an explicit list: an explicit list drifts
/// stale as `GlobalArgs` grows (it had already missed `SOCKET_STRICT` /
/// `SOCKET_VENDOR_SOURCE`, whose validating parsers abort every invocation
/// with exit 2 on ambient garbage), and `main` migrates legacy
/// `SOCKET_PATCH_*` names into `SOCKET_*` at startup, which the prefix also
/// covers. Tests re-seed (via `.env()`, after this scrub) only the handful
/// they deliberately control.
fn socket_cmd(cwd: &Path) -> Command {
    let mut cmd = hermetic_command(&binary());
    cmd.current_dir(cwd);
    cmd
}

/// A manifest with one patch referencing one blob. Used as the baseline
/// `.socket/manifest.json` for every test below.
const MANIFEST_JSON: &str = r#"{
  "patches": {
    "pkg:npm/__repair_test__@1.0.0": {
      "uuid": "11111111-1111-4111-8111-111111111111",
      "exportedAt": "2024-01-01T00:00:00Z",
      "files": {
        "package/index.js": {
          "beforeHash": "0000000000000000000000000000000000000000000000000000000000000000",
          "afterHash":  "765b5c40e14fd7c5d6a2b8063c4aa7dc6571e09f6817f8572f2cc9febf51a44b"
        }
      },
      "vulnerabilities": {},
      "description": "synthetic repair test patch",
      "license": "MIT",
      "tier": "free"
    }
  }
}"#;

/// The manifest's one `afterHash`: the git-sha256 of [`REFERENCED_BYTES`],
/// so the blob the fixtures write under it verifies (`repair` re-hashes
/// every referenced blob it finds).
const REFERENCED_HASH: &str = "765b5c40e14fd7c5d6a2b8063c4aa7dc6571e09f6817f8572f2cc9febf51a44b";
const REFERENCED_BYTES: &[u8] = b"patched content";

fn make_socket_dir(root: &Path) -> PathBuf {
    let socket = root.join(".socket");
    std::fs::create_dir_all(&socket).expect("create .socket");
    std::fs::write(socket.join("manifest.json"), MANIFEST_JSON).expect("write manifest");
    socket
}

fn write_blob(socket: &Path, hash: &str, content: &[u8]) {
    let blobs = socket.join("blobs");
    std::fs::create_dir_all(&blobs).expect("create blobs dir");
    std::fs::write(blobs.join(hash), content).expect("write blob");
}

fn run_repair(cwd: &Path, extra: &[&str]) -> (i32, String) {
    let mut args = vec!["repair", "--json", "--offline"];
    args.extend_from_slice(extra);
    let out = socket_cmd(cwd)
        .args(&args)
        .output()
        .expect("run socket-patch");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

// ---------------------------------------------------------------------------
// Error paths
// ---------------------------------------------------------------------------

#[test]
fn repair_with_no_manifest_emits_manifest_not_found_envelope() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(code, 1, "expected exit 1; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope must be valid JSON");
    assert_eq!(v["command"], "repair");
    assert_eq!(v["status"], "error");
    assert_eq!(v["error"]["code"], "manifest_not_found");
    // The early return fires before lock acquisition and before the
    // lock-file cleanup: repair must not conjure a `.socket/` directory
    // into a project that never had one.
    assert!(
        !tmp.path().join(".socket").exists(),
        "repair on a bare directory must not create .socket/"
    );
}

/// A project whose ONLY trace is a PRE-V5 hosted-mode redirect ledger
/// (`.socket/vendor/redirect-state.json`; v5 never writes one) — no manifest, no vendor
/// `state.json`, no `.socket/vendor/...` lockfile references — is a no-op for
/// repair, not a `manifest_not_found` error. Hosted redirects point at
/// patch.socket.dev URLs and leave no local artifacts to rebuild or sweep, so
/// repair must exit success with an informational `redirect_only_project`
/// skip and route the user to `scan --mode hosted`.
#[test]
fn repair_redirect_only_project_is_informational_no_op() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let redirect_dir = tmp.path().join(".socket").join("vendor");
    std::fs::create_dir_all(&redirect_dir).unwrap();
    // Minimal valid ledger; repair must not validate its contents.
    std::fs::write(
        redirect_dir.join("redirect-state.json"),
        r#"{ "version": 1, "mode": "hosted" }"#,
    )
    .unwrap();

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(
        code, 0,
        "redirect-only repair must succeed; stdout=\n{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["command"], "repair");
    assert_eq!(v["status"], "success");
    // No error envelope — specifically NOT manifest_not_found.
    assert!(
        v.get("error").is_none() || v["error"].is_null(),
        "redirect-only repair must not carry an error; got {v}"
    );
    // One informational skip event routing to hosted mode.
    let events = v["events"].as_array().expect("events array");
    let skip = events
        .iter()
        .find(|e| e["action"] == "skipped")
        .expect("a skipped event");
    assert_eq!(skip["errorCode"], "redirect_only_project");
    assert!(
        skip["reason"]
            .as_str()
            .unwrap_or("")
            .contains("scan --mode hosted"),
        "skip reason must route to hosted mode; got {skip}"
    );
}

/// The v5 shape of a hosted-only project: NO ledger at all, just a lockfile
/// whose entry pins a hosted patch (v5 hosted mode writes only lockfile
/// edits). Repair discovers the pin and takes the same informational
/// `redirect_only_project` skip — never `manifest_not_found` — and writes
/// nothing (no `.socket/` appears).
#[test]
fn repair_hosted_lockfile_pin_only_project_is_informational_no_op() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("package-lock.json"),
        r#"{
  "name": "hosted-fixture",
  "version": "0.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "hosted-fixture", "version": "0.0.0" },
    "node_modules/left-pad": {
      "name": "left-pad",
      "version": "1.3.0",
      "resolved": "https://patch.socket.dev/patch/npm/left-pad/1.3.0/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz",
      "integrity": "sha512-PATCHED=="
    }
  }
}
"#,
    )
    .unwrap();
    let lock_before = std::fs::read(tmp.path().join("package-lock.json")).unwrap();

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(
        code, 0,
        "hosted-pin-only repair must succeed; stdout=\n{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["status"], "success", "{v}");
    let events = v["events"].as_array().expect("events array");
    assert!(
        events
            .iter()
            .any(|e| e["action"] == "skipped" && e["errorCode"] == "redirect_only_project"),
        "the hosted pin alone must take the redirect-only skip; got {v}"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("package-lock.json")).unwrap(),
        lock_before,
        "repair never touches hosted wiring"
    );
    assert!(
        !tmp.path().join(".socket").exists(),
        "a project with nothing to repair never grows .socket/"
    );
}

/// The human (non-JSON) path of the redirect-only no-op: exit 0 with the
/// informational message on stdout (not stderr, not an error).
#[test]
fn repair_redirect_only_project_human_mode_prints_note() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let redirect_dir = tmp.path().join(".socket").join("vendor");
    std::fs::create_dir_all(&redirect_dir).unwrap();
    std::fs::write(
        redirect_dir.join("redirect-state.json"),
        r#"{ "version": 1, "mode": "hosted" }"#,
    )
    .unwrap();

    let out = socket_cmd(tmp.path())
        .args(["repair", "--offline"])
        .output()
        .expect("run socket-patch");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Hosted patches need no local repair"),
        "human mode must print the informational note; got stdout=\n{stdout}"
    );
}

#[test]
fn repair_with_invalid_manifest_emits_manifest_invalid_envelope() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    std::fs::write(socket.join("manifest.json"), "{ not valid json").unwrap();

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(code, 1, "expected exit 1; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["command"], "repair");
    assert_eq!(v["status"], "error");
    // A malformed manifest must surface as a deterministic `manifest_invalid`
    // envelope (the shared manifest-load mapping, #931 — not the generic
    // `repair_failed`) whose message names the manifest-parse failure. (A bare
    // `manifest_not_found` here would mean the invalid file was silently
    // ignored — exactly the regression this test guards against.)
    let code_str = v["error"]["code"].as_str().expect("error.code");
    assert_eq!(
        code_str, "manifest_invalid",
        "invalid manifest must report manifest_invalid, got {code_str}"
    );
    let msg = v["error"]["message"].as_str().expect("error.message");
    assert!(
        msg.contains("manifest"),
        "error message should name the manifest parse failure; got {msg}"
    );
    // A parse failure must not be reported as a no-op success: nothing was
    // cleaned or downloaded.
    assert_eq!(v["summary"]["removed"], 0);
    assert_eq!(v["summary"]["downloaded"], 0);
    assert_eq!(v["events"].as_array().expect("events array").len(), 0);
}

/// A run killed by a signal never runs the destructor that removes its
/// staging directory, so `rollback --dry-run`'s blob stage (and now
/// `apply`'s download overlay, and a torn atomic write's stage file) stayed
/// under `.socket/` for good: nothing looked for them. Every lock-taking
/// command now sweeps the `.socket-stage-*` leftovers once it holds the
/// lock. Only entries older than an hour go: a younger one could belong to
/// a run on a filesystem whose locks do not exclude.
#[cfg(unix)]
#[test]
fn lock_holders_sweep_stale_stage_leftovers() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);

    let age = |path: &Path| {
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        std::fs::File::open(path)
            .and_then(|f| f.set_modified(two_hours_ago))
            .expect("backdate the entry");
    };
    let stale_dir = socket.join(".socket-stage-dryrun-blobs-AbC123");
    std::fs::create_dir_all(&stale_dir).unwrap();
    std::fs::write(stale_dir.join(REFERENCED_HASH), REFERENCED_BYTES).unwrap();
    age(&stale_dir);
    let stale_file = socket.join(".socket-stage-manifest.json-0000");
    std::fs::write(&stale_file, b"{").unwrap();
    age(&stale_file);
    let fresh_dir = socket.join(".socket-stage-apply-blobs-XyZ789");
    std::fs::create_dir_all(&fresh_dir).unwrap();
    // Not a stage: never touched, however old.
    let unrelated = socket.join("notes.txt");
    std::fs::write(&unrelated, b"keep").unwrap();
    age(&unrelated);

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout=\n{stdout}");
    assert!(!stale_dir.exists(), "the stale stage dir is swept");
    assert!(!stale_file.exists(), "the stale stage file is swept");
    assert!(fresh_dir.exists(), "a recent stage is left alone");
    assert!(unrelated.exists(), "only stage entries are swept");
    assert!(
        socket.join("blobs").join(REFERENCED_HASH).exists(),
        "the cache entry a stale stage hardlinked is untouched"
    );
}

/// `--offline` (strict airgap, no network) and `--download-only`
/// (network-only, skip cleanup) are mutually exclusive — the
/// command rejects the combination up-front with exit code 2 and
/// an `invalid_args` error in JSON mode. Covers the early-exit
/// branch at the top of `commands::repair::run`.
#[test]
fn repair_offline_and_download_only_are_mutually_exclusive() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = socket_cmd(tmp.path())
        .args(["repair", "--json", "--offline", "--download-only"])
        .output()
        .expect("run socket-patch");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 for invalid flag combo; stdout=\n{}",
        String::from_utf8_lossy(&out.stdout),
    );
    let v: serde_json::Value = serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["error"]["code"], "invalid_args");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("mutually exclusive"),
        "error message should mention 'mutually exclusive'; got {v}"
    );
}

/// Same flag-combo rejection in the non-JSON (human text) path —
/// exit 2 with a stderr error message.
#[test]
fn repair_offline_and_download_only_human_mode_errors_to_stderr() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = socket_cmd(tmp.path())
        .args(["repair", "--offline", "--download-only"])
        .output()
        .expect("run socket-patch");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("mutually exclusive"),
        "stderr should mention 'mutually exclusive'; got {stderr}"
    );
}

// ---------------------------------------------------------------------------
// Cleanup paths
// ---------------------------------------------------------------------------

#[test]
fn repair_offline_with_no_orphans_succeeds_quietly() {
    // Manifest references one hash; that exact blob is on disk. No
    // orphans, nothing to download (offline), nothing to clean up.
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(code, 0, "expected exit 0; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["command"], "repair");
    assert_eq!(v["status"], "success");
    assert_eq!(v["summary"]["removed"], 0);
    assert_eq!(v["summary"]["downloaded"], 0);
    assert_eq!(v["summary"]["verified"], 0);
    // Nothing to do offline with the referenced blob present: no events at all.
    assert_eq!(
        v["events"].as_array().expect("events array").len(),
        0,
        "no-op repair must emit no events; got {}",
        v["events"]
    );
    // The referenced blob must remain untouched.
    assert!(
        socket.join("blobs").join(REFERENCED_HASH).exists(),
        "referenced blob must survive a no-op repair"
    );
}

#[test]
fn repair_preview_and_restore_both_refuse_a_file_in_place_of_the_cache_directory() {
    use crate::common::envelope::{find_event, parse_json_envelope, warning_codes};

    let tmp = tempfile::tempdir().unwrap();
    let socket = make_socket_dir(tmp.path());
    let legacy = socket.join("blob");
    std::fs::create_dir(&legacy).unwrap();
    std::fs::write(legacy.join(REFERENCED_HASH), REFERENCED_BYTES).unwrap();
    let cache = socket.join("blobs");
    std::fs::write(&cache, b"not a directory").unwrap();

    for flags in [&["--dry-run"][..], &[]] {
        let (code, stdout) = run_repair(tmp.path(), flags);
        assert_eq!(code, 1, "{flags:?}: {stdout}");
        let env = parse_json_envelope(&stdout);
        assert!(!warning_codes(&env).contains(&"legacy_blob_dir".to_string()));
        let failure = find_event(&env, "failed", Some("offline_missing_sources"));
        assert_eq!(failure["details"]["hash"], REFERENCED_HASH);
        assert_eq!(std::fs::read(&cache).unwrap(), b"not a directory");
        assert_eq!(
            std::fs::read(legacy.join(REFERENCED_HASH)).unwrap(),
            REFERENCED_BYTES
        );
    }
}

/// An intact legacy blob can only count as restored if the writer accepts
/// its destination. Both the cache directory and a dangling entry can link.
#[cfg(unix)]
#[test]
fn repair_preview_refuses_the_same_linked_legacy_destinations_as_a_real_run() {
    use crate::common::envelope::{find_event, parse_json_envelope, warning_codes};

    for link_directory in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let socket = make_socket_dir(tmp.path());
        let legacy = socket.join("blob");
        std::fs::create_dir(&legacy).unwrap();
        std::fs::write(legacy.join(REFERENCED_HASH), REFERENCED_BYTES).unwrap();

        let cache = socket.join("blobs");
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = if link_directory {
            std::os::unix::fs::symlink(&target, &cache).unwrap();
            cache
        } else {
            std::fs::create_dir(&cache).unwrap();
            let entry = cache.join(REFERENCED_HASH);
            std::os::unix::fs::symlink(target.join(REFERENCED_HASH), &entry).unwrap();
            entry
        };

        for flags in [&["--dry-run"][..], &[]] {
            let (code, stdout) = run_repair(tmp.path(), flags);
            assert_eq!(code, 1, "{link:?} {flags:?}: {stdout}");
            let env = parse_json_envelope(&stdout);
            assert_eq!(env["status"], "partialFailure");
            assert!(!warning_codes(&env).contains(&"legacy_blob_dir".to_string()));
            let failure = find_event(&env, "failed", Some("offline_missing_sources"));
            assert_eq!(failure["details"]["hash"], REFERENCED_HASH);
            assert!(link.is_symlink());
            assert!(!target.join(REFERENCED_HASH).exists());
            assert_eq!(
                std::fs::read(legacy.join(REFERENCED_HASH)).unwrap(),
                REFERENCED_BYTES
            );
        }
    }
}

#[test]
fn repair_offline_removes_orphan_blob() {
    // Manifest references one hash, but `.socket/blobs/` has BOTH that
    // hash AND an orphan. Cleanup should remove the orphan and keep the
    // referenced one.
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);
    let orphan_hash = "deadbeef".repeat(8); // 64 chars
    write_blob(&socket, &orphan_hash, b"orphaned content");

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(code, 0, "expected exit 0; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["status"], "success");
    // The paths CLI_CONTRACT.md's "GC summary" jq recipe reads (#1257): the
    // shared `gc` object, its bytes mirrored into `summary.bytesFreed`.
    let freed = b"orphaned content".len() as u64;
    assert_eq!(
        v["gc"],
        serde_json::json!({
            "removedBlobs": 1,
            "removedDiffArchives": 0,
            "removedPackageArchives": 0,
            "bytesFreed": freed,
            "removedRegistryEntries": 0,
        }),
        "{v:#}"
    );
    assert_eq!(v["summary"]["bytesFreed"], freed);
    assert_eq!(v["summary"]["failed"], 0);
    // The GC carrier event carries the bytes but is not a removed patch
    // entry, so `summary.removed` stays 0.
    assert_eq!(v["summary"]["removed"], 0, "{v:#}");
    let carrier = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "removed")
        .expect("GC carrier event");
    assert_eq!(carrier["bytes"], freed);
    assert_eq!(carrier["details"]["count"], 1);

    // The referenced blob must survive; the orphan must be gone.
    assert!(
        socket.join("blobs").join(REFERENCED_HASH).exists(),
        "referenced blob must not be deleted"
    );
    assert!(
        !socket.join("blobs").join(&orphan_hash).exists(),
        "orphan blob must be deleted"
    );
}

#[test]
fn repair_dry_run_does_not_remove_orphan_blob() {
    // With `--dry-run`, the orphan should be REPORTED but stay on disk.
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);
    let orphan_hash = "cafebabe".repeat(8);
    write_blob(&socket, &orphan_hash, b"orphaned content");

    let (code, stdout) = run_repair(tmp.path(), &["--dry-run"]);
    assert_eq!(code, 0, "expected exit 0; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["status"], "success");
    assert_eq!(v["dryRun"], true);

    // Dry-run must actually DETECT the orphan, not merely emit a generic
    // "verified" event. The cleanup-preview event reports `count` (orphans
    // that would be removed) and `checked` (total blobs scanned). With one
    // referenced blob + one orphan on disk, that's count=1 / checked=2.
    let events = v["events"].as_array().expect("events array");
    let verified: Vec<&serde_json::Value> = events
        .iter()
        .filter(|e| e["action"] == "verified")
        .collect();
    assert_eq!(
        verified.len(),
        1,
        "dry-run must emit exactly one cleanup-preview event; got events={events:?}"
    );
    assert_eq!(
        verified[0]["details"]["count"], 1,
        "dry-run must report exactly one would-be-removed orphan; got {}",
        verified[0]
    );
    assert_eq!(
        verified[0]["details"]["checked"], 2,
        "dry-run must report both blobs as checked; got {}",
        verified[0]
    );
    // The preview is reported in `gc` (would-remove counts, like rollback's
    // dry-run `gc`); the carrier bumps no counter, and nothing was removed.
    assert_eq!(v["gc"]["removedBlobs"], 1, "{v:#}");
    assert_eq!(v["summary"]["verified"], 0);
    assert_eq!(
        v["summary"]["removed"], 0,
        "dry-run must not record any actual removals"
    );

    // Neither blob may be touched on disk in dry-run mode.
    assert!(
        socket.join("blobs").join(&orphan_hash).exists(),
        "dry-run must not delete orphan blobs"
    );
    assert!(
        socket.join("blobs").join(REFERENCED_HASH).exists(),
        "dry-run must not delete the referenced blob"
    );
}

#[test]
fn repair_download_only_skips_cleanup() {
    // `--download-only` skips the cleanup pass. An orphan that would
    // normally be removed should still be on disk afterward.
    //
    // We can't use `run_repair` here because it injects `--offline`,
    // and `--offline` is mutually exclusive with `--download-only`
    // (offline = strict airgap, download-only = network-only). Invoke
    // the binary directly. The already-present `afterHash` blob fully
    // satisfies the download phase — there's nothing missing to fetch, so
    // the test stays hermetic (no network).
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);
    let orphan_hash = "feedface".repeat(8);
    write_blob(&socket, &orphan_hash, b"orphaned content");

    let out = socket_cmd(tmp.path())
        .args(["repair", "--json", "--download-only"])
        .output()
        .expect("run socket-patch");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(code, 0, "expected exit 0; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("envelope JSON");
    assert_eq!(v["status"], "success");
    // The cleanup pass must be skipped entirely: zero removals AND no
    // cleanup event recorded. (Checking the orphan file alone would also
    // pass if the command silently no-op'd, so pin the summary/events too.)
    assert_eq!(
        v["summary"]["removed"], 0,
        "--download-only must not remove anything"
    );
    let events = v["events"].as_array().expect("events array");
    assert!(
        events
            .iter()
            .all(|e| e["action"] != "removed" && e["action"] != "verified"),
        "--download-only must emit no cleanup event; got events={events:?}"
    );
    assert!(v.get("gc").is_none(), "no sweep ran, so no `gc`: {v:#}");
    assert_eq!(v["summary"]["bytesFreed"], 0);
    // Both the referenced blob and the orphan must survive untouched.
    assert!(
        socket.join("blobs").join(REFERENCED_HASH).exists(),
        "referenced blob must survive --download-only"
    );
    assert!(
        socket.join("blobs").join(&orphan_hash).exists(),
        "--download-only must skip cleanup; orphan should still exist"
    );
}

/// Regression: a FAILED cleanup pass must not be silently swallowed by
/// `--json` / `--silent`. The human loud path warns on stderr
/// ("Warning: blob cleanup failed: ...") and continues with exit 0 — but
/// both warnings in `repair_inner`'s cleanup arms were gated on
/// `!(json || silent)`, so:
///   * `repair --json` emitted a clean `status: success` envelope with zero
///     events — a machine consumer could not distinguish "cleaned up fine"
///     from "cleanup failed with EACCES and the orphan is still there";
///   * `repair --silent` ("suppress non-error output") muted the failure
///     entirely, though an error is exactly what --silent must still print.
///
/// The fixture makes cleanup fail deterministically: the blobs dir is
/// read-only (r-x), so the orphan unlink fails EACCES while directory
/// listing and stat still work.
#[cfg(unix)]
#[test]
fn repair_cleanup_failure_is_reported_in_json_and_silent_modes() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);
    let orphan = "0badf00d".repeat(8); // 64 chars, not referenced
    write_blob(&socket, &orphan, b"orphan bytes");
    let blobs_dir = socket.join("blobs");
    std::fs::set_permissions(&blobs_dir, std::fs::Permissions::from_mode(0o555))
        .expect("chmod blobs dir read-only");

    // Control (loud human mode): proves the fixture actually trips the
    // cleanup-failure path — the warning is on stderr and the run still
    // exits 0 (cleanup failure is warn-and-continue, not fatal). If this
    // fails, the environment can unlink from a r-x dir (e.g. running as
    // root) and the assertions below would be vacuous.
    let loud = socket_cmd(tmp.path())
        .args(["repair", "--offline"])
        .output()
        .expect("run socket-patch");
    assert_eq!(
        loud.status.code(),
        Some(0),
        "control: cleanup failure must stay non-fatal; stderr=\n{}",
        String::from_utf8_lossy(&loud.stderr)
    );
    assert!(
        String::from_utf8_lossy(&loud.stderr).contains("blob cleanup failed"),
        "control: loud human mode must warn about the failed cleanup; stderr=\n{}",
        String::from_utf8_lossy(&loud.stderr)
    );
    assert!(
        blobs_dir.join(&orphan).exists(),
        "control: the orphan must have survived the failed cleanup"
    );

    // JSON mode: the envelope must carry the cleanup failure as an
    // informational skip event (warn-and-continue semantics preserved:
    // status stays success, exit stays 0, nothing was removed).
    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(
        code, 0,
        "json: cleanup failure stays non-fatal; stdout=\n{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["status"], "success");
    assert_eq!(v["summary"]["removed"], 0);
    let events = v["events"].as_array().expect("events array");
    let skip = events
        .iter()
        .find(|e| e["action"] == "skipped" && e["errorCode"] == "cleanup_failed")
        .unwrap_or_else(|| {
            panic!("json: envelope must record the failed cleanup; got events={events:?}")
        });
    assert!(
        skip["reason"].as_str().unwrap_or("").contains("blob"),
        "the skip reason must name the failing cleanup pass; got {skip}"
    );

    // Silent mode: stdout stays empty, but the failure warning must still
    // reach stderr — --silent suppresses non-ERROR output only.
    let silent = socket_cmd(tmp.path())
        .args(["repair", "--offline", "--silent"])
        .output()
        .expect("run socket-patch");
    assert_eq!(silent.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&silent.stdout).trim().is_empty(),
        "--silent must keep stdout empty; got:\n{}",
        String::from_utf8_lossy(&silent.stdout)
    );
    assert!(
        String::from_utf8_lossy(&silent.stderr).contains("blob cleanup failed"),
        "--silent must NOT mute the cleanup-failure warning; stderr=\n{}",
        String::from_utf8_lossy(&silent.stderr)
    );

    // Restore permissions so the tempdir can be cleaned up.
    std::fs::set_permissions(&blobs_dir, std::fs::Permissions::from_mode(0o755))
        .expect("restore blobs dir permissions");
}

// ---------------------------------------------------------------------------
// Advisory lock — the lock file never outlives the run
//
// Every mutating command's lock guard reclaims a leftover `apply.lock` in
// place and removes it (plus an otherwise-empty `.socket/`) when it drops;
// that contract is pinned here.
// ---------------------------------------------------------------------------

/// Take an exclusive flock on the binary's lock file path (the same
/// `fs2` primitive the binary uses). Returns the open file handle whose
/// drop releases the lock — keep it bound for the test's duration.
fn take_external_lock(socket_dir: &Path) -> std::fs::File {
    use fs2::FileExt;
    let path = socket_dir.join("apply.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .expect("open lock file");
    file.try_lock_exclusive()
        .expect("test could not take initial lock");
    file
}

/// A leftover `apply.lock` from an earlier (or crashed) run is reclaimed
/// in place and gone once a successful repair's lock guard drops.
#[test]
fn repair_deletes_leftover_lock_file_on_success() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);
    std::fs::write(socket.join("apply.lock"), b"leftover").expect("stage stale lock");

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(code, 0, "expected exit 0; stdout=\n{stdout}");
    assert!(
        !socket.join("apply.lock").exists(),
        "repair must delete the leftover apply.lock"
    );
}

/// Even with no pre-existing lock file, the acquire creates one
/// (`create(true)`); repair must clean up after itself so a finished
/// run leaves no lock file either way.
#[test]
fn repair_deletes_probe_created_lock_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);
    assert!(!socket.join("apply.lock").exists());

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(code, 0, "expected exit 0; stdout=\n{stdout}");
    assert!(
        !socket.join("apply.lock").exists(),
        "repair must leave no apply.lock behind"
    );
}

/// The lock file is runtime state, not project state: `--dry-run` mutates
/// nothing that belongs to the project, but its guard still reclaims a
/// leftover `apply.lock` and removes it on the way out — no `if !dry_run`
/// gate may creep back around the release.
#[test]
fn repair_dry_run_also_removes_leftover_lock_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);
    std::fs::write(socket.join("apply.lock"), b"leftover").expect("stage stale lock");

    let (code, stdout) = run_repair(tmp.path(), &["--dry-run"]);
    assert_eq!(code, 0, "expected exit 0; stdout=\n{stdout}");
    assert!(
        !socket.join("apply.lock").exists(),
        "a dry run leaves no apply.lock behind either"
    );
    assert!(
        socket.join("manifest.json").exists()
            && socket.join("blobs").join(REFERENCED_HASH).exists(),
        "project state is untouched by the dry run"
    );
}

/// A LIVE holder makes repair refuse with `lock_held` (exit 1) and
/// keeps its lock file — repair resets leftover state, it never steals
/// a lock out from under a running process.
#[test]
fn repair_refuses_and_keeps_lock_when_live_holder() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    let _external = take_external_lock(&socket);

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(code, 1, "expected lock_held exit 1; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["command"], "repair");
    assert_eq!(v["status"], "error");
    assert_eq!(v["error"]["code"], "lock_held");
    assert!(
        socket.join("apply.lock").exists(),
        "a refused repair must leave the live holder's lock file alone"
    );
}

/// The lock-file cleanup runs on every completion path, not as a success
/// reward: a repair that fails past the lock (here: an unparseable
/// manifest → `manifest_invalid`) still drops its guard and the file with it.
#[test]
fn repair_deletes_lock_file_even_when_repair_fails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    std::fs::write(socket.join("manifest.json"), "{ not valid json").unwrap();
    std::fs::write(socket.join("apply.lock"), b"leftover").expect("stage stale lock");

    let (code, stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(
        code, 1,
        "expected manifest_invalid exit 1; stdout=\n{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["error"]["code"], "manifest_invalid");
    assert!(
        !socket.join("apply.lock").exists(),
        "the lock-file cleanup must run on the failure path too"
    );
}

// ---------------------------------------------------------------------------
// Manifest-path override
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Online fetch path — exercises the network branch via mock server
// ---------------------------------------------------------------------------

/// #648: a token whose org cannot be resolved (`/v0/organizations` answers
/// 500) puts repair's download on the public proxy. Stderr says so at client
/// construction; `--json` must carry the same `api_auth_fallback` warning in
/// `warnings[]`, as scan / get / apply / vendor do.
#[tokio::test]
async fn repair_json_reports_unresolved_org_fallback_in_warnings() {
    let content = b"patched-content\n";
    let after_hash = git_sha256(content);

    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/organizations"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/patch/blob/{after_hash}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .expect(1)
        .mount(&mock)
        .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = MANIFEST_JSON.replace(REFERENCED_HASH, &after_hash);
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();

    let token = format!("sktsec_{}_api", "x".repeat(44));
    let out = socket_cmd(tmp.path())
        .args([
            "repair",
            "--json",
            "--download-only",
            "--api-url",
            &mock.uri(),
            "--proxy-url",
            &mock.uri(),
            "--api-token",
            &token,
        ])
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(
        out.status.code(),
        Some(0),
        "the proxy serves the blob; stdout={stdout}; stderr={stderr}"
    );
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid JSON");
    assert_eq!(v["summary"]["downloaded"], 1, "{v}");
    let warnings = v["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("no warnings[]: {v}; stderr={stderr}"));
    assert!(
        warnings.iter().any(|w| w["code"] == "api_auth_fallback"
            && w["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("Could not determine your organization"))),
        "api_auth_fallback missing from repair's warnings[]: {v}; stderr={stderr}"
    );
}

/// CA-P01: a repair that finds every blob present downloads nothing, so
/// it needs no API client. With a token and no org, building one asks the
/// API for the org (`GET /v0/organizations`), and repair used to build one
/// only to address its telemetry. Its one request is now the telemetry
/// event, on the route the credentials alone select (no org is known, so
/// the anonymous proxy).
#[tokio::test]
async fn repair_with_nothing_to_download_never_asks_for_the_org() {
    let content = b"patched-content\n";
    let after_hash = git_sha256(content);

    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/organizations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "organizations": { "org-1": {
                "id": "org-1", "name": "Lazy", "image": null, "plan": "free", "slug": ORG_SLUG
            }}
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201))
        .mount(&mock)
        .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = MANIFEST_JSON.replace(REFERENCED_HASH, &after_hash);
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();
    write_blob(&socket, &after_hash, content);

    // Telemetry on (the builder forces it off), token set, org absent, and
    // both hosts pinned to the mock so every request is seen.
    let out = socket_cmd(tmp.path())
        .args(["repair", "--json"])
        .env("SOCKET_TELEMETRY_DISABLED", "0")
        .env("SOCKET_API_URL", mock.uri())
        .env("SOCKET_PROXY_URL", mock.uri())
        .env("SOCKET_API_TOKEN", format!("sktsec_{}_api", "x".repeat(44)))
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout}; stderr={stderr}"
    );

    let reqs = mock.received_requests().await.expect("recording enabled");
    let log: Vec<String> = reqs
        .iter()
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect();
    assert_eq!(
        log,
        ["POST /patch/telemetry"],
        "a repair that downloads nothing sends only its telemetry event"
    );
}

#[tokio::test]
async fn repair_online_downloads_missing_blob() {
    // Manifest references a blob whose content we control. The blob is
    // NOT on disk, so repair (without --offline) must fetch it from the
    // mock API and write it under .socket/blobs/.
    let content = b"patched-content\n";
    let after_hash = git_sha256(content);

    let mock = MockServer::start().await;
    let blob_endpoint = format!("/v0/orgs/{ORG_SLUG}/patches/blob/{after_hash}");
    Mock::given(method("GET"))
        .and(path(blob_endpoint.clone()))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .expect(1)
        .mount(&mock)
        .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = format!(
        r#"{{
  "patches": {{
    "pkg:npm/__repair_online__@1.0.0": {{
      "uuid": "11111111-1111-4111-8111-111111111111",
      "exportedAt": "2024-01-01T00:00:00Z",
      "files": {{
        "package/index.js": {{
          "beforeHash": "0000000000000000000000000000000000000000000000000000000000000000",
          "afterHash": "{after_hash}"
        }}
      }},
      "vulnerabilities": {{}},
      "description": "synthetic",
      "license": "MIT",
      "tier": "free"
    }}
  }}
}}"#
    );
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();

    let out = socket_cmd(tmp.path())
        .args(["repair", "--json", "--download-only"])
        .env("SOCKET_API_URL", mock.uri())
        .env("SOCKET_API_TOKEN", "fake-token-for-test")
        .env("SOCKET_ORG_SLUG", ORG_SLUG)
        .output()
        .expect("run socket-patch");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(
        code, 0,
        "repair fetch must succeed; stdout={stdout}; stderr={stderr}"
    );
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid JSON");
    assert_eq!(v["status"], "success");
    assert_eq!(v["summary"]["downloaded"], 1);

    // The fetched blob must be written to .socket/blobs/<hash>.
    let blob_path = socket.join("blobs").join(&after_hash);
    assert!(blob_path.exists(), "fetched blob must be persisted");
    let body = std::fs::read(&blob_path).unwrap();
    assert_eq!(body, content);

    // Prove the network path was actually exercised against the mock — that
    // the `downloaded: 1` count and the on-disk blob came from a real GET to
    // the blob endpoint, not from some cache/short-circuit that fabricated
    // the count. wiremock records every request it received.
    let requests = mock
        .received_requests()
        .await
        .expect("wiremock should be recording requests");
    let blob_hits: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == blob_endpoint)
        .collect();
    assert_eq!(
        blob_hits.len(),
        1,
        "repair must issue exactly one GET to {blob_endpoint}; saw {} request(s): {:?}",
        requests.len(),
        requests
            .iter()
            .map(|r| r.url.path().to_string())
            .collect::<Vec<_>>(),
    );
    assert_eq!(format!("{}", blob_hits[0].method), "GET");
}

/// A blob that is on disk with the wrong bytes (a `core.autocrlf` checkout
/// of a committed `.socket/blobs/`, a truncated file) used to read as
/// "present": `repair` said all blobs were there and `apply` failed on it
/// forever. `repair` re-hashes every referenced blob and downloads a
/// mismatching one again, replacing it — the before blob as well as the
/// after blob.
#[tokio::test]
async fn repair_online_redownloads_corrupt_blobs() {
    let patched = b"patched\ncontent\n";
    let original = b"original\ncontent\n";
    let after_hash = git_sha256(patched);
    let before_hash = git_sha256(original);

    let mock = MockServer::start().await;
    for (hash, content) in [(&after_hash, &patched[..]), (&before_hash, &original[..])] {
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/{ORG_SLUG}/patches/blob/{hash}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
            .expect(1)
            .mount(&mock)
            .await;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = MANIFEST_JSON
        .replace(REFERENCED_HASH, &after_hash)
        .replace(&"0".repeat(64), &before_hash);
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();
    // The CRLF form of the after blob and a truncated before blob.
    write_blob(&socket, &after_hash, b"patched\r\ncontent\r\n");
    write_blob(&socket, &before_hash, &original[..5]);

    let run = |extra: &[&str]| {
        let mut args = vec!["repair"];
        args.extend_from_slice(extra);
        let out = socket_cmd(tmp.path())
            .args(&args)
            .env("SOCKET_API_URL", mock.uri())
            .env("SOCKET_API_TOKEN", "fake-token-for-test")
            .env("SOCKET_ORG_SLUG", ORG_SLUG)
            .output()
            .expect("run socket-patch");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    // A dry run says what it found and changes nothing.
    let (code, stdout, stderr) = run(&["--dry-run"]);
    assert_eq!(code, Some(0), "stdout={stdout}; stderr={stderr}");
    assert!(
        stdout.contains("Found 2 corrupt blobs") && stdout.contains("Would download:"),
        "stdout={stdout}"
    );
    assert_eq!(
        std::fs::read(socket.join("blobs").join(&after_hash)).unwrap(),
        b"patched\r\ncontent\r\n"
    );

    let (code, stdout, stderr) = run(&["--json"]);
    assert_eq!(code, Some(0), "stdout={stdout}; stderr={stderr}");
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid JSON");
    assert_eq!(v["status"], "success", "{v}");
    assert_eq!(v["summary"]["downloaded"], 1, "one aggregate event: {v}");
    let downloaded = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "downloaded")
        .unwrap_or_else(|| panic!("no downloaded event: {v}"));
    assert_eq!(downloaded["details"]["count"], 2, "{v}");
    assert_eq!(downloaded["details"]["corrupt"], 2, "{v}");

    assert_eq!(
        std::fs::read(socket.join("blobs").join(&after_hash)).unwrap(),
        patched,
        "the corrupt after blob was replaced"
    );
    assert_eq!(
        std::fs::read(socket.join("blobs").join(&before_hash)).unwrap(),
        original,
        "the corrupt before blob was replaced"
    );

    // Healed: a second run has nothing to fetch (the mocks expect one GET
    // each) and says so.
    let (code, stdout, stderr) = run(&[]);
    assert_eq!(code, Some(0), "stdout={stdout}; stderr={stderr}");
    assert!(
        stdout.contains("All blobs are present locally."),
        "stdout={stdout}"
    );
}

/// A corrupt blob whose re-download fails stays on disk (a failed download
/// never deletes), and the run is a failure: `repair` must not say
/// "complete" over a blob `apply` will refuse.
#[tokio::test]
async fn repair_reports_a_corrupt_blob_it_could_not_redownload() {
    let patched = b"patched\ncontent\n";
    let after_hash = git_sha256(patched);
    // No blob route: the fetch 404s.
    let mock = MockServer::start().await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        MANIFEST_JSON.replace(REFERENCED_HASH, &after_hash),
    )
    .unwrap();
    write_blob(&socket, &after_hash, b"patched\r\ncontent\r\n");

    let out = socket_cmd(tmp.path())
        .args(["repair"])
        .env("SOCKET_API_URL", mock.uri())
        .env("SOCKET_API_TOKEN", "fake-token-for-test")
        .env("SOCKET_ORG_SLUG", ORG_SLUG)
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={stdout}; stderr={stderr}"
    );
    assert!(stdout.contains("Found 1 corrupt blob"), "stdout={stdout}");
    assert!(
        stderr.contains("Failed to download 1 blob")
            && stderr.contains("Repair finished with errors"),
        "stderr={stderr}"
    );
    assert!(!stdout.contains("Repair complete."), "stdout={stdout}");
    assert_eq!(
        std::fs::read(socket.join("blobs").join(&after_hash)).unwrap(),
        b"patched\r\ncontent\r\n",
        "a failed download leaves the entry as it was"
    );
}

#[test]
fn repair_honors_manifest_path_override() {
    // Put the manifest somewhere other than `.socket/manifest.json` and
    // confirm `--manifest-path` finds it. This exercises the
    // `resolved_manifest_path` codepath.
    let tmp = tempfile::tempdir().expect("tempdir");
    let custom_dir = tmp.path().join("custom");
    std::fs::create_dir_all(&custom_dir).unwrap();
    std::fs::write(custom_dir.join("patches.json"), MANIFEST_JSON).unwrap();
    // The manifest's blob sits beside it, so the offline run has nothing
    // to fetch (a missing blob fails an offline repair).
    write_blob(&custom_dir, REFERENCED_HASH, REFERENCED_BYTES);

    // Negative control: with NO `.socket/manifest.json` and no override,
    // repair must fail to find a manifest. This proves the success below is
    // attributable to `--manifest-path` and not to some incidental default
    // path resolution.
    let (ctrl_code, ctrl_stdout) = run_repair(tmp.path(), &[]);
    assert_eq!(
        ctrl_code, 1,
        "control: repair without override must fail; stdout=\n{ctrl_stdout}"
    );
    let cv: serde_json::Value = serde_json::from_str(&ctrl_stdout).expect("control envelope JSON");
    assert_eq!(cv["error"]["code"], "manifest_not_found");

    let out = socket_cmd(tmp.path())
        .args([
            "repair",
            "--json",
            "--offline",
            "--manifest-path",
            "custom/patches.json",
        ])
        .output()
        .expect("run socket-patch");
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0; stdout=\n{}\nstderr=\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let v: serde_json::Value = serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(v["command"], "repair");
    assert_eq!(v["status"], "success");
    // The override manifest's one blob is on disk beside it and there are
    // no orphans to remove.
    assert_eq!(v["summary"]["removed"], 0);
    assert_eq!(v["summary"]["downloaded"], 0);
    assert!(custom_dir.join("blobs").join(REFERENCED_HASH).exists());
}

/// Regression: download failures are ERRORS, and `--silent` suppresses
/// NON-error output only — so a silent human-mode repair whose downloads
/// fail must still say so on stderr, not exit 1 completely mute.
///
/// Before the fix the only failure report was `format_fetch_result`'s
/// stdout print, gated on `!(json || silent)`: `repair --silent` swallowed
/// the failure entirely, leaving a bare exit 1 that a caller can't
/// distinguish from any other error. (Same class as the `get` download-loop
/// silent-swallow; `--json` runs carry the failure in the envelope instead.)
#[tokio::test]
async fn repair_silent_still_reports_download_failures_on_stderr() {
    // Mock API with NO blob route mounted: every fetch 404s → counted as
    // failed ("Blob not found on server"), with no retries or live egress
    // (`hermetic_command` keeps telemetry off).
    let mock = MockServer::start().await;

    let tmp = tempfile::tempdir().expect("tempdir");
    // Manifest references REFERENCED_HASH with no blob on disk → the online
    // download phase must attempt (and fail) the fetch. No orphans, so the
    // cleanup phase stays quiet either way.
    make_socket_dir(tmp.path());

    // Loud control: the failure is user-visible and exits 1 — guards the
    // silent assertion below against passing vacuously if the fetch path
    // stops failing (or stops being attempted) altogether.
    let loud = socket_cmd(tmp.path())
        .args(["repair"])
        .env("SOCKET_API_URL", mock.uri())
        .env("SOCKET_API_TOKEN", "fake-token-for-test")
        .env("SOCKET_ORG_SLUG", ORG_SLUG)
        .output()
        .expect("run socket-patch");
    let loud_all = format!(
        "{}{}",
        String::from_utf8_lossy(&loud.stdout),
        String::from_utf8_lossy(&loud.stderr)
    );
    assert_eq!(
        loud.status.code(),
        Some(1),
        "control: repair with failing downloads must exit 1; output=\n{loud_all}"
    );
    assert!(
        loud_all.contains("Failed to download"),
        "control: loud repair must report the download failure; output=\n{loud_all}"
    );

    let silent = socket_cmd(tmp.path())
        .args(["repair", "--silent"])
        .env("SOCKET_API_URL", mock.uri())
        .env("SOCKET_API_TOKEN", "fake-token-for-test")
        .env("SOCKET_ORG_SLUG", ORG_SLUG)
        .output()
        .expect("run socket-patch");
    let silent_stdout = String::from_utf8_lossy(&silent.stdout);
    let silent_stderr = String::from_utf8_lossy(&silent.stderr);
    assert_eq!(
        silent.status.code(),
        Some(1),
        "silent repair with failing downloads must still exit 1; stderr=\n{silent_stderr}"
    );
    assert!(
        silent_stdout.trim().is_empty(),
        "--silent must keep stdout free of progress output; got:\n{silent_stdout}"
    );
    assert!(
        silent_stderr.contains("Failed to download"),
        "--silent must not swallow download-failure errors (errors are \
         exempt from --silent); stderr=\n{silent_stderr}"
    );
}

/// Regression: `--silent` ("Suppress non-error output") must mute the
/// human-readable progress that `repair` prints to stdout — "Found N
/// missing", "Downloading…", the cleanup summary and "Repair complete.".
///
/// Before the fix every informational print in `repair_inner` was gated on
/// `--json` ALONE, so `repair --silent` (no `--json`) still flooded stdout,
/// contradicting the flag's contract (and `get`/`apply`, which gate on
/// `!json && !silent`). We run an offline repair that has real work to
/// report — an orphan blob to sweep — once silent and once not, and prove
/// the silent run emits NOTHING on stdout while the loud control does.
#[test]
fn repair_silent_suppresses_human_stdout() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    // Keep the referenced blob (survives) plus an orphan (swept) so cleanup
    // has something to announce in the non-silent control.
    write_blob(&socket, REFERENCED_HASH, REFERENCED_BYTES);
    let orphan = "deadbeef".repeat(8); // 64 hex chars, not referenced
    write_blob(&socket, &orphan, b"orphan bytes");

    // Loud control (offline, human mode): stdout must carry the summary.
    let loud = socket_cmd(tmp.path())
        .args(["repair", "--offline"])
        .output()
        .expect("run socket-patch");
    assert_eq!(loud.status.code(), Some(0));
    let loud_out = String::from_utf8_lossy(&loud.stdout);
    assert!(
        loud_out.contains("Repair complete."),
        "control: human repair must print progress; stdout=\n{loud_out}"
    );

    // Re-stage the orphan (the control swept it) so the silent run has the
    // identical workload — only the flag differs.
    write_blob(&socket, &orphan, b"orphan bytes");

    let silent = socket_cmd(tmp.path())
        .args(["repair", "--offline", "--silent"])
        .output()
        .expect("run socket-patch");
    assert_eq!(
        silent.status.code(),
        Some(0),
        "silent repair must still succeed; stderr=\n{}",
        String::from_utf8_lossy(&silent.stderr),
    );
    let silent_out = String::from_utf8_lossy(&silent.stdout);
    assert!(
        silent_out.trim().is_empty(),
        "--silent must suppress all human stdout; got:\n{silent_out}"
    );
    // And the work still happened: the orphan was actually swept.
    assert!(
        !socket.join("blobs").join(&orphan).exists(),
        "silent repair must still perform cleanup (orphan should be gone)"
    );
}

// ---------------------------------------------------------------------------
// Retention: one policy for every patch still in the manifest (#893)
// ---------------------------------------------------------------------------

/// `repair` (alias `gc`) must keep the beforeHash blob of a patch that is
/// still in the manifest: it is the only local restore data, and `repair`
/// cannot download it again (its fetch covers afterHash blobs only). Before
/// #893 the sweep kept afterHash blobs only, so an offline rollback of a
/// still-active patch failed after any `repair` and told the user to run
/// `repair`. A beforeHash blob that only a manifest-absent patch referenced
/// is still collected.
#[test]
fn repair_keeps_active_patch_before_blob_so_offline_rollback_still_works() {
    const ORIGINAL: &[u8] = b"module.exports = 'original';\n";
    const PATCHED: &[u8] = b"module.exports = 'patched';\n";
    let before = git_sha256(ORIGINAL);
    let after = git_sha256(PATCHED);
    let purl = "pkg:npm/repair-retention@1.0.0";

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "repair-retention-root", "version": "0.0.0" }"#,
    )
    .unwrap();
    let pkg = root.join("node_modules/repair-retention");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        r#"{ "name": "repair-retention", "version": "1.0.0" }"#,
    )
    .unwrap();
    std::fs::write(pkg.join("index.js"), PATCHED).unwrap();

    let socket = root.join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = serde_json::json!({
        "patches": {
            purl: {
                "uuid": "22222222-2222-4222-8222-222222222222",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {
                    "package/index.js": { "beforeHash": before, "afterHash": after }
                },
                "vulnerabilities": {},
                "description": "retention test patch",
                "license": "MIT",
                "tier": "free"
            }
        }
    });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    // The layout `get` leaves: both blobs of the active patch.
    write_blob(&socket, &before, ORIGINAL);
    write_blob(&socket, &after, PATCHED);
    // An original only a removed patch referenced is still garbage.
    let stale_original = git_sha256(b"original of a removed patch\n");
    write_blob(&socket, &stale_original, b"original of a removed patch\n");

    let (code, stdout) = run_repair(root, &[]);
    assert_eq!(code, 0, "repair must succeed; stdout=\n{stdout}");
    assert!(
        socket.join("blobs").join(&before).exists(),
        "repair must keep the active patch's beforeHash blob; stdout=\n{stdout}"
    );
    assert!(socket.join("blobs").join(&after).exists());
    assert!(
        !socket.join("blobs").join(&stale_original).exists(),
        "an original no manifest patch references is still swept"
    );

    let out = socket_cmd(root)
        .args(["rollback", "--offline", "--json"])
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "offline rollback after repair must succeed; stdout=\n{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(v["status"], "success", "stdout=\n{stdout}");
    assert_eq!(std::fs::read(pkg.join("index.js")).unwrap(), ORIGINAL);
}
