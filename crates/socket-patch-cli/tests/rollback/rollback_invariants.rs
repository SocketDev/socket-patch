//! Integration tests for `rollback` driven through the built binary against
//! hand-written manifests: error paths, the offline/online before-blob gate,
//! not-installed entries, the JSON shape, and real restores of fake
//! installed packages. Nothing reaches a real registry; network cases hit an
//! unroutable localhost port.

use crate::common::envelope::{codes_in, events};
use crate::common::{binary, git_sha256, hermetic_command};

use std::path::{Path, PathBuf};
use std::process::Command;

/// A `rollback` command with the hermetic `SOCKET_*` environment
/// (`hermetic_command`) and the working directory pinned. All tests build
/// their child process through here so none can be satisfied by ambient
/// environment instead of the code path.
///
/// The child process inherits the parent's environment, so an ambient value
/// would let a test pass via the environment instead of via the flag (and the
/// real code path) it is named after — e.g. an ambient `SOCKET_OFFLINE=true`
/// would satisfy the `--offline` tests even if `--offline` were broken, and
/// `SOCKET_MANIFEST_PATH` would silently redirect the manifest out from under
/// the no-manifest / override tests. The shared builder scrubs by prefix,
/// not by list: an explicit list rots as flags are added (one missed
/// `SOCKET_VENDOR_SOURCE`, whose ambient garbage aborted every invocation
/// with a clap usage error). Tests that need a `SOCKET_*` var seed it AFTER
/// this scrub via `.env()`.
fn rollback_cmd(cwd: &Path) -> Command {
    let mut cmd = hermetic_command(&binary());
    cmd.arg("rollback").current_dir(cwd);
    cmd
}

const MANIFEST_JSON: &str = r#"{
  "patches": {
    "pkg:npm/__rollback_test__@1.0.0": {
      "uuid": "33333333-3333-4333-8333-333333333333",
      "exportedAt": "2024-01-01T00:00:00Z",
      "files": {
        "package/index.js": {
          "beforeHash": "0000000000000000000000000000000000000000000000000000000000000000",
          "afterHash":  "1111111111111111111111111111111111111111111111111111111111111111"
        }
      },
      "vulnerabilities": {},
      "description": "synthetic rollback test patch",
      "license": "MIT",
      "tier": "free"
    }
  }
}"#;

/// The `action` event for `purl`; panics with the envelope when absent.
fn event_for<'a>(v: &'a serde_json::Value, action: &str, purl: &str) -> &'a serde_json::Value {
    events(v)
        .iter()
        .find(|e| e["action"] == action && e["purl"] == purl)
        .unwrap_or_else(|| panic!("no `{action}` event for {purl} in:\n{v:#}"))
}

fn make_socket_dir(root: &Path) -> PathBuf {
    let socket = root.join(".socket");
    std::fs::create_dir_all(&socket).expect("create .socket");
    std::fs::write(socket.join("manifest.json"), MANIFEST_JSON).expect("write manifest");
    socket
}

/// Install the `MANIFEST_JSON` package (`__rollback_test__@1.0.0`) as a fake
/// npm package so the crawler discovers it. The installed `index.js` matches
/// NEITHER manifest hash — the file exists and is not already original, so
/// the engine genuinely needs the before-blob and the pre-flight gate must
/// protect it. Since the gate reorder, only installed packages enter the
/// before-blob plan: a manifest-only fixture no longer exercises the gate.
fn install_manifest_package(root: &Path) {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "rollback-invariants-root", "version": "0.0.0" }"#,
    )
    .expect("write root package.json");
    let pkg_dir = root.join("node_modules/__rollback_test__");
    std::fs::create_dir_all(&pkg_dir).expect("create package dir");
    std::fs::write(
        pkg_dir.join("package.json"),
        r#"{ "name": "__rollback_test__", "version": "1.0.0" }"#,
    )
    .expect("write package.json");
    std::fs::write(pkg_dir.join("index.js"), b"installed-but-drifted\n").expect("write index.js");
}

fn run(cwd: &Path, args: &[&str]) -> (i32, String) {
    let out = rollback_cmd(cwd)
        .args(args)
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
fn rollback_with_no_manifest_emits_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, stdout) = run(tmp.path(), &["--json", "--offline"]);
    assert_eq!(code, 1, "no manifest must exit 1; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(v["command"], "rollback");
    assert_eq!(v["status"], "error");
    assert_eq!(v["error"]["code"], "manifest_not_found");
    assert_eq!(v["events"], serde_json::json!([]), "a full error envelope");
    assert_eq!(v["summary"]["failed"], 0);
    // The `error.code` pins the specific failure, so an exit 1 for some
    // other reason (e.g. ambient env steering it elsewhere) can't pass.
    // The human `Error:` line is rendered in `rollback_render.rs`.
}

#[test]
fn rollback_unknown_identifier_emits_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    make_socket_dir(tmp.path());
    let (code, stdout) = run(
        tmp.path(),
        &["--json", "--offline", "pkg:npm/does-not-exist@9.9.9"],
    );
    assert_eq!(code, 1, "unknown identifier must exit 1; stdout=\n{stdout}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(v["command"], "rollback");
    assert_eq!(v["status"], "error");
    assert_eq!(v["error"]["code"], "patch_not_found");
    assert_eq!(v["events"], serde_json::json!([]), "a full error envelope");
    // The human `Error:` line is rendered in `rollback_render.rs`.
}

/// A record whose purl type has no crawler in this CLI (a newer CLI's
/// ecosystem, a type in another case) cannot be rolled back here. The run
/// used to count it in the confirmation prompt, then do nothing and report
/// a bare success. It is named instead (a `skipped` /
/// `unsupported_ecosystem` event, a `warnings[]` entry, a stderr warning),
/// kept out of the prompt, and its record stays in the manifest.
#[test]
fn rollback_names_records_of_an_unsupported_ecosystem_and_keeps_them() {
    const SWIFT: &str = "pkg:swift/github.com/apple/swift-nio@2.60.0";
    const CASE: &str = "pkg:NPM/left-pad@1.3.0";
    let before = git_sha256(crate::rollback_fixture::ORIG_INDEX);
    let after = git_sha256(crate::rollback_fixture::PATCHED_INDEX);
    let project = || {
        let tmp = tempfile::tempdir().expect("tempdir");
        crate::rollback_fixture::write_socket_manifest(
            tmp.path(),
            &[
                crate::rollback_fixture::manifest_entry(
                    SWIFT,
                    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                    &before,
                    &after,
                ),
                crate::rollback_fixture::manifest_entry(
                    CASE,
                    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                    &before,
                    &after,
                ),
            ],
        );
        tmp
    };
    let recorded = |root: &Path| -> Vec<String> {
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join(".socket/manifest.json")).expect("manifest"),
        )
        .expect("manifest JSON");
        let mut keys: Vec<String> = manifest["patches"]
            .as_object()
            .expect("patches")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    };

    let tmp = project();
    let (code, stdout) = run(tmp.path(), &["--json", "--offline"]);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["status"], "success", "{v:#}");
    for purl in [SWIFT, CASE] {
        assert_eq!(
            event_for(&v, "skipped", purl)["errorCode"],
            "unsupported_ecosystem",
            "{v:#}"
        );
    }
    assert!(
        codes_in(&v["warnings"]).contains(&"unsupported_ecosystem".to_string()),
        "{v:#}"
    );
    assert_eq!(
        recorded(tmp.path()),
        vec![CASE, SWIFT],
        "nothing was rolled back, so the records stay"
    );

    // Human mode: no prompt over patches the run cannot touch (stdin is not
    // a terminal here, so a prompt would print its auto-accept note), and
    // the records are named.
    let tmp = project();
    let out = rollback_cmd(tmp.path())
        .args(["--offline"])
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert!(
        !stderr.contains("Non-interactive mode detected"),
        "no confirmation over records it cannot roll back: stdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stderr.contains("Warning:") && stderr.contains(SWIFT) && stderr.contains(CASE),
        "{stderr}"
    );
    assert_eq!(recorded(tmp.path()), vec![CASE, SWIFT]);
}

/// The beforeHash pinned in `MANIFEST_JSON` (deliberately not staged on
/// disk by the missing-blob tests).
const MISSING_BEFORE_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn invalid_before_hash_is_never_a_cache_hit_or_a_download_candidate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let socket = make_socket_dir(root);
    install_manifest_package(root);
    let manifest = MANIFEST_JSON.replace(MISSING_BEFORE_HASH, "invalid");
    std::fs::write(socket.join("manifest.json"), &manifest).unwrap();
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    std::fs::write(socket.join("blobs/invalid"), b"not a blob").unwrap();
    for preview in [true, false] {
        let mut args = vec!["--json", "--offline"];
        if preview {
            args.push("--dry-run");
        }
        let (code, stdout) = run(root, &args);
        assert_eq!(code, 1, "{stdout}");
        let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let event = event_for(&v, "failed", "pkg:npm/__rollback_test__@1.0.0");
        assert_eq!(event["errorCode"], "missing_blob");
        let err = event["error"].as_str().unwrap();
        assert!(err.contains("Invalid beforeHash"), "{err}");
        assert!(!err.contains("Re-run without --offline"), "{err}");
        assert_eq!(
            std::fs::read_to_string(socket.join("manifest.json")).unwrap(),
            manifest
        );
        assert_eq!(
            std::fs::read(root.join("node_modules/__rollback_test__/index.js")).unwrap(),
            b"installed-but-drifted\n"
        );
    }
}

#[test]
fn rollback_offline_with_missing_before_blob_partial_failure() {
    // The package is INSTALLED (drifted bytes, so the before-blob is
    // genuinely needed) but its beforeHash blob is NOT on disk; --offline
    // means we won't fetch. Rollback must fail out before touching
    // anything — and the JSON envelope must SAY so. The bail fires before
    // the rollback loop produces any per-package results, so the failures
    // are synthesized — `--json` mutes the stderr explanation, so an
    // envelope claiming `summary.failed: 0` with no events would leave
    // machine consumers zero diagnostic. (The package is installed because
    // an entry with no installed package never enters the blob plan — see
    // `rollback_only_not_installed_entry_is_never_blob_gated`.)
    let tmp = tempfile::tempdir().expect("tempdir");
    make_socket_dir(tmp.path());
    install_manifest_package(tmp.path());
    let (code, stdout) = run(tmp.path(), &["--json", "--offline"]);
    assert_eq!(
        code, 1,
        "offline + missing blob must exit 1; stdout=\n{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    // Nothing could be rolled back: a total failure (#1066).
    assert_eq!(v["status"], "error");
    assert_eq!(v["error"]["code"], "rollback_failed");
    assert_eq!(v["summary"]["rolledBack"], 0);
    assert_eq!(v["summary"]["skipped"], 0);
    assert_eq!(v["dryRun"], false, "not a dry-run");
    // The gated package is counted as failed — same per-package counter
    // semantics as a mid-run failure.
    assert_eq!(
        v["summary"]["failed"], 1,
        "the blob-gated package must be counted as failed; stdout=\n{stdout}"
    );
    // Nothing was restored, so the GC was skipped (the retry's revert data
    // must survive) and says so.
    assert!(v.get("gc").is_none(), "stdout=\n{stdout}");
    assert!(codes_in(&v["warnings"]).contains(&"gc_skipped".to_string()));
    let evs = events(&v);
    assert_eq!(
        evs.len(),
        1,
        "the bail must synthesize one failed event per gated package; stdout=\n{stdout}"
    );
    let entry = &evs[0];
    assert_eq!(entry["action"], "failed");
    assert_eq!(entry["errorCode"], "missing_blob");
    assert_eq!(entry["purl"], "pkg:npm/__rollback_test__@1.0.0");
    assert!(
        !entry["details"]["path"]
            .as_str()
            .expect("path string")
            .is_empty(),
        "a blob-gated package is installed, so its path must be reported; stdout=\n{stdout}"
    );
    assert!(
        entry.get("files").is_none(),
        "nothing was restored on the bail"
    );
    // The per-file record names the blob. The remedy must not point at
    // `repair`, which cannot fetch originals (#893); the remedy itself is
    // checked on the human `Failed to roll back:` line in
    // `rollback_render.rs`, which renders this same `error` string.
    let err = entry["error"].as_str().expect("error message string");
    assert!(!err.contains("repair"), "got: {err}");
    let verified = entry["details"]["filesVerified"]
        .as_array()
        .expect("filesVerified array");
    let file = verified
        .iter()
        .find(|f| f["file"] == "package/index.js")
        .unwrap_or_else(|| panic!("gated file must appear in filesVerified; stdout=\n{stdout}"));
    assert_eq!(
        file["status"], "missingBlob",
        "the engine's missing_blob vocabulary, camelCased; stdout=\n{stdout}"
    );
    assert_eq!(
        file["targetHash"], MISSING_BEFORE_HASH,
        "the missing blob hash must be machine-readable"
    );
    let msg = file["message"].as_str().expect("message string");
    assert!(
        msg.contains(MISSING_BEFORE_HASH),
        "message must name the missing hash; got: {msg}"
    );
}

/// Online counterpart: the blob download fires (against an unroutable
/// localhost port, so the failure is instant and nothing leaves the
/// machine), the still-missing re-check aborts, and the envelope carries
/// the same synthesized per-package failures with the download reason.
///
/// Also pins the client-notice dedupe: building an API client per internal
/// phase (telemetry client in `run()`, then a second one for this download)
/// printed the core "No SOCKET_API_TOKEN set" notice twice in a single
/// rollback invocation.
#[test]
fn rollback_undownloadable_blob_envelope_names_blob() {
    let tmp = tempfile::tempdir().expect("tempdir");
    make_socket_dir(tmp.path());
    install_manifest_package(tmp.path());
    let out = rollback_cmd(tmp.path())
        .args([
            "--json",
            "--api-url",
            "http://127.0.0.1:1/",
            "--proxy-url",
            "http://127.0.0.1:1/",
        ])
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(
        out.status.code(),
        Some(1),
        "undownloadable blob must exit 1; stdout=\n{stdout}\nstderr=\n{stderr}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    // The only patch failed: a total failure (#1066).
    assert_eq!(v["status"], "error", "stdout=\n{stdout}");
    assert_eq!(v["error"]["code"], "rollback_failed", "stdout=\n{stdout}");
    assert_eq!(v["summary"]["failed"], 1, "stdout=\n{stdout}");
    let evs = events(&v);
    assert_eq!(evs.len(), 1, "stdout=\n{stdout}");
    let entry = &evs[0];
    assert_eq!(entry["action"], "failed");
    assert_eq!(entry["errorCode"], "missing_blob");
    assert_eq!(entry["purl"], "pkg:npm/__rollback_test__@1.0.0");
    let err = entry["error"].as_str().expect("error message string");
    assert!(!err.contains("repair"), "got: {err}");
    let verified = entry["details"]["filesVerified"]
        .as_array()
        .expect("filesVerified array");
    let file = verified
        .iter()
        .find(|f| f["file"] == "package/index.js")
        .unwrap_or_else(|| panic!("gated file must appear in filesVerified; stdout=\n{stdout}"));
    assert_eq!(file["status"], "missingBlob");
    assert_eq!(file["targetHash"], MISSING_BEFORE_HASH);
    let msg = file["message"].as_str().expect("message string");
    assert!(
        msg.contains("could not be downloaded") && msg.contains(MISSING_BEFORE_HASH),
        "message must name the download failure and the hash; got: {msg}"
    );

    // The env is scrubbed (no SOCKET_API_TOKEN) and socket-cli config is
    // vetoed by the SOCKET_NO_CONFIG=1 that `hermetic_command` forces, so
    // every client build wants the no-token notice. Under --json it is
    // muted entirely; in human mode it must appear exactly once per
    // invocation, not once per internal phase.
    assert!(
        !stderr.contains("No SOCKET_API_TOKEN set"),
        "--json must mute the no-token notice; stderr=\n{stderr}"
    );
    let human = rollback_cmd(tmp.path())
        .args([
            "--api-url",
            "http://127.0.0.1:1/",
            "--proxy-url",
            "http://127.0.0.1:1/",
        ])
        .output()
        .expect("run socket-patch");
    let human_stderr = String::from_utf8_lossy(&human.stderr).to_string();
    let notes = human_stderr.matches("No SOCKET_API_TOKEN set").count();
    assert_eq!(
        notes, 1,
        "the no-token notice must print exactly once per run; stderr=\n{human_stderr}"
    );
}

// ---------------------------------------------------------------------------
// Not-installed manifest entries (apply-mirrored contract)
// ---------------------------------------------------------------------------

/// Shared assertions for the "manifest holds ONLY a not-installed entry"
/// envelope, blob staged or not — the two must be indistinguishable, because
/// a not-installed entry never enters the before-blob plan at all.
///
/// CONTRACT (deliberately ASYMMETRIC with `apply`): a manifest whose
/// in-scope entries ALL lack an installed package exits 0 with status
/// `success`. Apply's job is "make the tree patched", so its all-unmatched
/// run is a `partialFailure` — the job was NOT done; rollback's job is
/// "make the tree unpatched", and a not-installed package already
/// satisfies that end state. Each such entry is surfaced as one `skipped`
/// event with `errorCode: "package_not_installed"` — NEVER as a failed
/// event: `summary.failed` stays 0.
fn assert_only_not_installed_envelope(code: i32, stdout: &str) {
    assert_eq!(
        code, 0,
        "all-not-installed succeeds quietly (the tree is already unpatched; \
         see the asymmetry contract above); stdout=\n{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(stdout).expect("valid JSON");
    assert_eq!(v["command"], "rollback");
    assert_eq!(v["status"], "success", "stdout=\n{stdout}");
    assert_eq!(v["summary"]["rolledBack"], 0);
    assert_eq!(
        v["summary"]["failed"], 0,
        "nothing was attempted, so nothing failed — a not-installed entry \
         is a skip, not a failure; stdout=\n{stdout}"
    );
    assert_eq!(v["summary"]["skipped"], 1, "stdout=\n{stdout}");
    let skipped: Vec<&serde_json::Value> = events(&v)
        .iter()
        .filter(|e| e["action"] == "skipped")
        .collect();
    assert_eq!(
        skipped.len(),
        1,
        "exactly one skipped event for the one not-installed entry; \
         stdout=\n{stdout}"
    );
    // The entry still leaves the manifest (the tree is already unpatched).
    assert_eq!(
        event_for(&v, "removed", "pkg:npm/__rollback_test__@1.0.0")["details"]["manifest"],
        true
    );
    let marker = skipped[0];
    assert_eq!(marker["action"], "skipped");
    assert_eq!(marker["purl"], "pkg:npm/__rollback_test__@1.0.0");
    assert_eq!(
        marker["errorCode"], "package_not_installed",
        "stdout=\n{stdout}"
    );
    assert!(
        marker.get("details").is_none(),
        "no installed tree to name; stdout=\n{stdout}"
    );
    assert!(
        !stdout.contains("missingBlob") && !stdout.contains("missing_blob"),
        "a not-installed entry must never surface a blob problem; stdout=\n{stdout}"
    );
}

#[test]
fn rollback_with_no_installed_packages_succeeds_quietly() {
    // beforeHash blob IS on disk, no installed packages match. Nothing to
    // roll back → exit 0: rollback's goal ("tree unpatched") is already
    // met, unlike apply's all-unmatched partialFailure (see the asymmetry
    // contract on `assert_only_not_installed_envelope`).
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    let before_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    let blobs = socket.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(blobs.join(before_hash), b"original content").unwrap();

    let (code, stdout) = run(tmp.path(), &["--json", "--offline"]);
    assert_only_not_installed_envelope(code, &stdout);
}

/// Regression (rollback ordering, pnpm matrix legs): the SAME manifest with
/// the before-blob MISSING must produce the identical envelope — the entry
/// has no installed package, so its blob is never planned, probed, or
/// fetched. Before the gate reorder this run hard-failed with exit 1,
/// `failed: 1`, and a synthesized `Cannot roll back: ... Before blob not
/// found` result carrying `path: ""` — a blob error for a package with
/// nothing on disk to roll back.
#[test]
fn rollback_only_not_installed_entry_is_never_blob_gated() {
    let tmp = tempfile::tempdir().expect("tempdir");
    make_socket_dir(tmp.path());
    // No node_modules, no .socket/blobs — nothing installed, no blobs.

    let (code, stdout) = run(tmp.path(), &["--json", "--offline"]);
    assert_only_not_installed_envelope(code, &stdout);
}

/// Online twin: a not-installed entry must not trigger a blob download
/// either. Both endpoints are pinned to an unroutable localhost port — if
/// the gate still planned this blob, the fetch would fail and the envelope
/// would carry a `could not be downloaded` failure. Instead the run never
/// fetches and reports the quiet not-installed success envelope.
#[test]
fn rollback_not_installed_entry_triggers_no_blob_download() {
    let tmp = tempfile::tempdir().expect("tempdir");
    make_socket_dir(tmp.path());

    let out = rollback_cmd(tmp.path())
        .args([
            "--json",
            "--api-url",
            "http://127.0.0.1:1/",
            "--proxy-url",
            "http://127.0.0.1:1/",
        ])
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_only_not_installed_envelope(out.status.code().unwrap_or(-1), &stdout);
    assert!(
        !stdout.contains("could not be downloaded") && !stderr.contains("could not be downloaded"),
        "no download may be attempted for a not-installed entry's blob; \
         stdout=\n{stdout}\nstderr=\n{stderr}"
    );
}

/// Mixed manifest: one entry INSTALLED with its before-blob missing (must
/// still fail with the pinned missing-blob abort envelope), one entry NOT
/// installed (must surface as a `skipped` `package_not_installed` event,
/// never as a failed one). The failure comes solely
/// from the installed package; the not-installed entry rides along as a
/// skip.
#[test]
fn rollback_mixed_installed_gated_and_not_installed_entries() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    // Two patches: `installed-target` (on disk below) and
    // `__ghost__` (nothing on disk). Both name missing before-blobs.
    std::fs::write(
        socket.join("manifest.json"),
        r#"{ "patches": {
            "pkg:npm/installed-target@1.0.0": {
                "uuid": "66666666-6666-4666-8666-666666666666",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": { "package/index.js": {
                    "beforeHash": "0000000000000000000000000000000000000000000000000000000000000000",
                    "afterHash":  "1111111111111111111111111111111111111111111111111111111111111111"
                }},
                "vulnerabilities": {}, "description": "x",
                "license": "MIT", "tier": "free"
            },
            "pkg:npm/__ghost__@2.0.0": {
                "uuid": "77777777-7777-4777-8777-777777777777",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": { "package/index.js": {
                    "beforeHash": "2222222222222222222222222222222222222222222222222222222222222222",
                    "afterHash":  "3333333333333333333333333333333333333333333333333333333333333333"
                }},
                "vulnerabilities": {}, "description": "x",
                "license": "MIT", "tier": "free"
            }
        }}"#,
    )
    .unwrap();
    // Install ONLY `installed-target`, with drifted bytes so the engine
    // genuinely needs the (absent) before-blob.
    std::fs::write(
        tmp.path().join("package.json"),
        r#"{ "name": "mixed-root", "version": "0.0.0" }"#,
    )
    .unwrap();
    let pkg_dir = tmp.path().join("node_modules/installed-target");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        r#"{ "name": "installed-target", "version": "1.0.0" }"#,
    )
    .unwrap();
    std::fs::write(pkg_dir.join("index.js"), b"patched-ish\n").unwrap();

    let (code, stdout) = run(tmp.path(), &["--json", "--offline"]);
    assert_eq!(
        code, 1,
        "the installed package's missing blob must fail the run; stdout=\n{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(v["status"], "partialFailure");
    assert_eq!(
        v["summary"]["failed"], 1,
        "only the installed, blob-gated package counts as failed; stdout=\n{stdout}"
    );
    assert_eq!(v["summary"]["skipped"], 1, "the ghost; stdout=\n{stdout}");
    let evs = events(&v);
    assert_eq!(
        evs.len(),
        2,
        "one failed event for the installed package plus one skipped \
         event for the ghost — never a synthesized ghost failure; \
         stdout=\n{stdout}"
    );
    let entry = &evs[0];
    assert_eq!(entry["action"], "failed");
    assert_eq!(entry["purl"], "pkg:npm/installed-target@1.0.0");
    assert!(
        !entry["details"]["path"]
            .as_str()
            .expect("path string")
            .is_empty(),
        "the gated package is installed — path must be reported; stdout=\n{stdout}"
    );
    // The pinned missing-blob abort envelope survives for the installed
    // package, in the engine's vocabulary.
    assert_eq!(entry["errorCode"], "missing_blob", "stdout=\n{stdout}");
    let verified = entry["details"]["filesVerified"]
        .as_array()
        .expect("filesVerified array");
    assert!(
        verified
            .iter()
            .any(|f| f["status"] == "missingBlob" && f["targetHash"] == MISSING_BEFORE_HASH),
        "the missing blob must be named with the engine's vocabulary; stdout=\n{stdout}"
    );
    // The ghost entry is a skipped event after the real results — not a
    // failure — and its (equally missing) before-blob must appear nowhere
    // in the failure output.
    let marker = &evs[1];
    assert_eq!(marker["action"], "skipped");
    assert_eq!(
        marker["purl"], "pkg:npm/__ghost__@2.0.0",
        "stdout=\n{stdout}"
    );
    assert_eq!(
        marker["errorCode"], "package_not_installed",
        "stdout=\n{stdout}"
    );
    assert!(
        !stdout.contains("2222222222222222222222222222222222222222222222222222222222222222"),
        "the not-installed entry's blob hash must never surface as a \
         failure; stdout=\n{stdout}"
    );
}

// ---------------------------------------------------------------------------
// Top-level JSON shape — locks the keys for downstream consumers.
// ---------------------------------------------------------------------------

#[test]
fn rollback_json_shape_has_documented_keys() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = make_socket_dir(tmp.path());
    let before_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    let blobs = socket.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(blobs.join(before_hash), b"original content").unwrap();

    let (_, stdout) = run(tmp.path(), &["--json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let keys: std::collections::BTreeSet<&str> =
        v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    // v5.0 (MAJOR): rollback prints the unified envelope. Its own payload
    // is `hosted.editedFiles` and `paths`; every outcome is an event.
    for key in [
        "command", "status", "dryRun", "events", "summary", "hosted", "paths",
    ] {
        assert!(keys.contains(key), "rollback JSON missing key: {key}");
    }
    for gone in [
        "rolledBack",
        "alreadyOriginal",
        "failed",
        "results",
        "vendored",
        "vendoredReverted",
        "vendoredPreserved",
        "vendoredKept",
        "vendoredFailed",
        "manifest",
    ] {
        assert!(!keys.contains(gone), "legacy key {gone} survived: {v:#}");
    }
    assert_eq!(v["command"], "rollback");
    assert!(v["hosted"]["editedFiles"].is_number());
    // `warnings` is the shared envelope key: omitted when nothing fired.
    assert!(v.get("warnings").is_none_or(|w| w.is_array()));
    // summary == the event counts.
    for action in [
        "discovered",
        "downloaded",
        "applied",
        "updated",
        "skipped",
        "failed",
        "removed",
        "verified",
        "rebuilt",
        "rolledBack",
    ] {
        let n = events(&v).iter().filter(|e| e["action"] == action).count();
        assert_eq!(v["summary"][action], n, "summary.{action}: {v:#}");
    }
    // The not-installed entry left the manifest: a `removed` event.
    let removed = event_for(&v, "removed", "pkg:npm/__rollback_test__@1.0.0");
    assert_eq!(removed["details"]["manifest"], true);
    assert!(v["gc"].is_object(), "the GC ran: {v:#}");
}

// ---------------------------------------------------------------------------
// Real rollback against an installed package
// ---------------------------------------------------------------------------

#[test]
fn rollback_restores_file_to_before_content() {
    // Simulate a patched-then-rollback workflow: node_modules has a
    // patched file (AFTER content), .socket/blobs/<beforeHash> holds
    // the original BEFORE bytes. rollback should restore the file to
    // the BEFORE content.
    let before = b"original-content\n";
    let after = b"patched-content\n";
    let before_hash = git_sha256(before);
    let after_hash = git_sha256(after);

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("package.json"),
        r#"{ "name": "rollback-test-root", "version": "0.0.0" }"#,
    )
    .unwrap();

    let pkg_dir = tmp.path().join("node_modules/rollback-target");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        r#"{ "name": "rollback-target", "version": "1.0.0" }"#,
    )
    .unwrap();
    // The installed file is currently in the patched (AFTER) state.
    std::fs::write(pkg_dir.join("index.js"), after).unwrap();

    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = format!(
        r#"{{
  "patches": {{
    "pkg:npm/rollback-target@1.0.0": {{
      "uuid": "11111111-1111-4111-8111-111111111111",
      "exportedAt": "2024-01-01T00:00:00Z",
      "files": {{
        "package/index.js": {{
          "beforeHash": "{before_hash}",
          "afterHash": "{after_hash}"
        }}
      }},
      "vulnerabilities": {{}},
      "description": "Synthetic rollback test",
      "license": "MIT",
      "tier": "free"
    }}
  }}
}}"#
    );
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();
    // Stage the BEFORE blob — required to roll back.
    let blobs = socket.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(blobs.join(&before_hash), before).unwrap();

    let out = rollback_cmd(tmp.path())
        .args(["--json", "--offline"])
        .output()
        .expect("run socket-patch");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(
        code,
        0,
        "rollback must succeed; stdout={stdout}; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid JSON");
    assert_eq!(v["status"], "success");
    assert_eq!(v["summary"]["rolledBack"], 1);
    assert_eq!(
        v["summary"]["failed"], 0,
        "no file should fail to roll back; stdout={stdout}"
    );
    assert_eq!(v["summary"]["skipped"], 0, "file was patched, not original");
    assert_eq!(v["dryRun"], false, "live rollback, not dry-run");
    // The event must name our package and actually list the restored file.
    let entry = event_for(&v, "rolledBack", "pkg:npm/rollback-target@1.0.0");
    assert_eq!(entry["uuid"], "11111111-1111-4111-8111-111111111111");
    let rolled = entry["files"].as_array().expect("files array");
    assert!(
        rolled.iter().any(|f| f["path"] == "package/index.js"),
        "index.js must be listed as rolled back; stdout={stdout}"
    );
    // ...and the entry left the manifest.
    assert_eq!(
        event_for(&v, "removed", "pkg:npm/rollback-target@1.0.0")["details"]["manifest"],
        true
    );

    // The file in node_modules should now contain the BEFORE bytes...
    let restored = std::fs::read(pkg_dir.join("index.js")).unwrap();
    assert_eq!(restored, before, "rollback must restore BEFORE content");
    // ...and its hash must match the manifest beforeHash (independent oracle,
    // not just byte-equality to the fixture constant).
    assert_eq!(
        git_sha256(&restored),
        before_hash,
        "restored content must hash to the manifest beforeHash"
    );
}

#[test]
fn rollback_already_original_skips_work() {
    // The installed file already matches the BEFORE hash — rollback
    // should report "already original" and skip the file rewrite.
    let before = b"original-content\n";
    let after = b"patched-content\n";
    let before_hash = git_sha256(before);
    let after_hash = git_sha256(after);

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("package.json"),
        r#"{ "name": "rb", "version": "0.0.0" }"#,
    )
    .unwrap();

    let pkg_dir = tmp.path().join("node_modules/already-orig");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        r#"{ "name": "already-orig", "version": "1.0.0" }"#,
    )
    .unwrap();
    // File is ALREADY the BEFORE content (not patched).
    std::fs::write(pkg_dir.join("index.js"), before).unwrap();

    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = format!(
        r#"{{
  "patches": {{
    "pkg:npm/already-orig@1.0.0": {{
      "uuid": "22222222-2222-4222-8222-222222222222",
      "exportedAt": "2024-01-01T00:00:00Z",
      "files": {{
        "package/index.js": {{
          "beforeHash": "{before_hash}",
          "afterHash": "{after_hash}"
        }}
      }},
      "vulnerabilities": {{}},
      "description": "x",
      "license": "MIT",
      "tier": "free"
    }}
  }}
}}"#
    );
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();
    let blobs = socket.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(blobs.join(&before_hash), before).unwrap();

    let out = rollback_cmd(tmp.path())
        .args(["--json", "--offline"])
        .output()
        .expect("run socket-patch");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(code, 0, "rollback must succeed; stdout={stdout}");
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid JSON");
    assert_eq!(v["status"], "success", "stdout={stdout}");
    assert_eq!(v["summary"]["skipped"], 1);
    assert_eq!(v["summary"]["rolledBack"], 0);
    assert_eq!(
        v["summary"]["failed"], 0,
        "no-op must not record a failure; stdout={stdout}"
    );
    assert_eq!(v["dryRun"], false);

    // The package must actually be discovered and reported as already
    // original, not merely produce a vacuous zero-work success.
    let entry = event_for(&v, "skipped", "pkg:npm/already-orig@1.0.0");
    assert_eq!(
        entry["errorCode"], "already_original",
        "file must verify as already original; stdout={stdout}"
    );
    assert!(
        entry.get("files").is_none(),
        "already-original package must roll back zero files; stdout={stdout}"
    );

    // File unchanged, and still hashes to the manifest beforeHash (independent
    // oracle, not just equality to the fixture constant).
    let content = std::fs::read(pkg_dir.join("index.js")).unwrap();
    assert_eq!(content, before);
    assert_eq!(git_sha256(&content), before_hash);
}

#[test]
fn rollback_dry_run_does_not_modify_file() {
    let before = b"original-content\n";
    let after = b"patched-content\n";
    let before_hash = git_sha256(before);
    let after_hash = git_sha256(after);

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("package.json"),
        r#"{ "name": "rb", "version": "0.0.0" }"#,
    )
    .unwrap();
    let pkg_dir = tmp.path().join("node_modules/dry-target");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        r#"{ "name": "dry-target", "version": "1.0.0" }"#,
    )
    .unwrap();
    std::fs::write(pkg_dir.join("index.js"), after).unwrap();

    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = format!(
        r#"{{
  "patches": {{
    "pkg:npm/dry-target@1.0.0": {{
      "uuid": "33333333-3333-4333-8333-333333333333",
      "exportedAt": "2024-01-01T00:00:00Z",
      "files": {{
        "package/index.js": {{
          "beforeHash": "{before_hash}",
          "afterHash": "{after_hash}"
        }}
      }},
      "vulnerabilities": {{}},
      "description": "x",
      "license": "MIT",
      "tier": "free"
    }}
  }}
}}"#
    );
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();
    let blobs = socket.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(blobs.join(&before_hash), before).unwrap();

    let out = rollback_cmd(tmp.path())
        .args(["--json", "--offline", "--dry-run"])
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(
        out.status.code(),
        Some(0),
        "dry-run must exit 0; stdout={stdout}; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Exit-0 + unchanged-file alone would also be satisfied by a dry-run that
    // silently discovered nothing. Prove the rollback was actually *previewed*:
    // the package must be discovered, flagged dryRun, and reported as a file
    // that WOULD be rolled back (no actual rollback performed).
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid JSON");
    assert_eq!(v["status"], "success", "dry-run status; stdout={stdout}");
    assert_eq!(v["dryRun"], true, "dry-run must set dryRun=true");
    // Nothing is actually written in a dry run: previews are `verified`.
    assert_eq!(
        v["summary"]["rolledBack"], 0,
        "dry-run must not roll anything back"
    );
    assert_eq!(
        v["summary"]["removed"], 0,
        "dry-run must not remove anything"
    );
    assert_eq!(
        v["summary"]["failed"], 0,
        "dry-run must not record failures"
    );
    // The would-be restore lists the file the engine confirmed it COULD
    // restore (current hash matches the patched AFTER state, before blob
    // available) — it genuinely walked the rollback path, just stopping
    // short of writing.
    let entry = events(&v)
        .iter()
        .find(|e| {
            e["action"] == "verified"
                && e["purl"] == "pkg:npm/dry-target@1.0.0"
                && e["details"].get("manifest").is_none()
        })
        .unwrap_or_else(|| panic!("dry-run must discover the installed package; stdout={stdout}"));
    let files = entry["files"].as_array().expect("files array");
    assert!(
        files.iter().any(|f| f["path"] == "package/index.js"),
        "dry-run must report the file as ready-to-roll-back; stdout={stdout}"
    );
    // The would-be manifest removal is previewed too.
    assert!(
        events(&v).iter().any(|e| e["action"] == "verified"
            && e["purl"] == "pkg:npm/dry-target@1.0.0"
            && e["details"]["manifest"] == true),
        "stdout={stdout}"
    );

    // Dry-run must NOT modify the file.
    let content = std::fs::read(pkg_dir.join("index.js")).unwrap();
    assert_eq!(content, after, "dry-run must not modify the installed file");
}

// ---------------------------------------------------------------------------
// Manifest-path override
// ---------------------------------------------------------------------------

#[test]
fn rollback_honors_manifest_path_override() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let custom_dir = tmp.path().join("custom");
    std::fs::create_dir_all(&custom_dir).unwrap();
    std::fs::write(custom_dir.join("patches.json"), MANIFEST_JSON).unwrap();
    // Stage the beforeHash blob next to the custom manifest.
    let blobs = custom_dir.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    let before_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    std::fs::write(blobs.join(before_hash), b"original content").unwrap();

    let out = rollback_cmd(tmp.path())
        .args([
            "--json",
            "--offline",
            "--manifest-path",
            "custom/patches.json",
        ])
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    // There is NO default `.socket/manifest.json` here, so reaching the
    // not-installed envelope (rather than the "Manifest not found" error)
    // can only mean the override path was honored. The manifest's only
    // entry has no installed package, so the run succeeds quietly (the
    // tree is already unpatched): exit 0, success, failed 0, entry
    // surfaced as a skipped marker in results[].
    assert!(v["error"].is_null(), "no error expected; stdout={stdout}");
    assert_eq!(v["status"], "success", "stdout={stdout}");
    assert_eq!(
        out.status.code(),
        Some(0),
        "all-not-installed succeeds quietly; stdout={stdout}; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(v["summary"]["rolledBack"], 0);
    assert_eq!(
        v["summary"]["failed"], 0,
        "not-installed is a skip, not a failure"
    );
    assert_eq!(
        event_for(&v, "skipped", "pkg:npm/__rollback_test__@1.0.0")["errorCode"],
        "package_not_installed",
        "the override manifest's entry must be the one reported; stdout={stdout}"
    );
}

// ---------------------------------------------------------------------------
// The API client is built only for a before-blob download
// ---------------------------------------------------------------------------

/// A project whose one package is installed at its patched bytes, with
/// the before-blob cached: `rollback` restores it from disk.
fn write_offline_satisfiable_project(root: &Path) -> PathBuf {
    let before = b"lazy rollback before\n";
    let after = b"lazy rollback after\n";
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "rollback-lazy-root", "version": "0.0.0" }"#,
    )
    .unwrap();
    let pkg_dir = root.join("node_modules/rollback-lazy");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        r#"{ "name": "rollback-lazy", "version": "1.0.0" }"#,
    )
    .unwrap();
    std::fs::write(pkg_dir.join("index.js"), after).unwrap();
    let socket = root.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::json!({ "patches": { "pkg:npm/rollback-lazy@1.0.0": {
            "uuid": "66666666-6666-4666-8666-666666666666",
            "exportedAt": "2024-01-01T00:00:00Z",
            "files": { "package/index.js": {
                "beforeHash": git_sha256(before), "afterHash": git_sha256(after)
            }},
            "vulnerabilities": {}, "description": "x", "license": "MIT", "tier": "free"
        }}})
        .to_string(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(git_sha256(before)), before).unwrap();
    pkg_dir.join("index.js")
}

/// CA-P01: with a token and no org, building the API client asks the API
/// for the org (`GET /v0/organizations`). A rollback that restores from
/// cached blobs needs no client, so it must not ask: its only request is
/// its telemetry event, on the route the credentials alone select (no org
/// is known, so the anonymous proxy).
#[tokio::test]
async fn rollback_from_cached_blobs_never_asks_for_the_org() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/organizations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "organizations": { "org-1": {
                "id": "org-1", "name": "Lazy", "image": null, "plan": "free", "slug": "lazy-org"
            }}
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201))
        .mount(&mock)
        .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let index_js = write_offline_satisfiable_project(tmp.path());

    // Telemetry on (the builder forces it off), token set, org absent, and
    // both hosts pinned to the mock so every request is seen.
    let out = rollback_cmd(tmp.path())
        .arg("--json")
        .env("SOCKET_TELEMETRY_DISABLED", "0")
        .env("SOCKET_API_URL", mock.uri())
        .env("SOCKET_PROXY_URL", mock.uri())
        .env(
            "SOCKET_API_TOKEN",
            "sktsec_00000000000000000000000000000000000000000000_api",
        )
        .output()
        .expect("run socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(index_js).unwrap(),
        b"lazy rollback before\n",
        "the cached blob restored the file"
    );

    let reqs = mock.received_requests().await.expect("recording enabled");
    let log: Vec<String> = reqs
        .iter()
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect();
    assert_eq!(
        log,
        ["POST /patch/telemetry"],
        "a rollback that fetches nothing sends only its telemetry event"
    );
}

/// CA-U07: the "No SOCKET_API_TOKEN set — using the public patch API
/// proxy" advisory describes where a fetch goes; a tokenless rollback that
/// fetches nothing must not print it. (The run that does download prints
/// it once: `rollback_undownloadable_blob_envelope_names_blob`.)
#[test]
fn tokenless_rollback_from_cached_blobs_prints_no_proxy_advisory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_offline_satisfiable_project(tmp.path());
    let out = rollback_cmd(tmp.path())
        .args(["--proxy-url", "http://127.0.0.1:1/"])
        .output()
        .expect("run socket-patch");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr={stderr}");
    assert!(
        !stderr.contains("public patch API proxy"),
        "nothing was fetched, so no proxy is in use; stderr={stderr}"
    );
}

use crate::vlt_hosted_common;
use crate::vlt_vendored;

/// An unscoped `rollback` over a vlt-vendored project reverts the `file`
/// node, its edges and package.json to the registry bytes and removes the
/// directory artifact.
#[test]
fn rollback_unscoped_reverts_a_vlt_vendored_entry() {
    use vlt_hosted_common as hosted;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    vlt_vendored::vendored_project(root, true);
    let cwd = root.to_str().unwrap().to_string();
    let (code, v, stderr) = hosted::run_json(root, &["rollback", "--offline", "--cwd", &cwd], &[]);
    assert_eq!(code, 0, "{v:#}\n{stderr}");
    assert_eq!(
        hosted::read(root, "vlt-lock.json"),
        vlt_vendored::registry_lock()
    );
    assert_eq!(
        hosted::read(root, "package.json"),
        vlt_vendored::PACKAGE_JSON
    );
    assert!(!root
        .join(format!(".socket/vendor/npm/{}", hosted::UUID))
        .exists());
}
