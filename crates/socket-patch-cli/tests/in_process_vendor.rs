//! In-process + envelope contract tests for `socket-patch vendor` (npm
//! backend, plus the golang apply-yields-to-vendor handshake, plus the gem
//! backend's `scan --mode vendored` arm — the one route into the vendor engine no
//! gem project had ever been driven through). The vlt legs live in
//! `in_process_vendor/vlt.rs`.
//!
//! The lifecycle tests call `socket_patch_cli::commands::vendor::run(args)`
//! directly (the in-process convention of `in_process_cargo_apply.rs` /
//! `in_process_edge_cases.rs`) and assert exit codes + disk state. The
//! in-process `run()` prints its JSON envelope to the process stdout, which
//! a test cannot capture — so every assertion that needs the envelope JSON
//! itself goes through the built binary (`CARGO_BIN_EXE_socket-patch`) with
//! a fully scrubbed child environment, exactly like the `e2e_*` suites.
//!
//! Hermeticity: every fixture stages its patch blob under `.socket/blobs/`
//! and runs with `--offline`/`offline: true`, so the patch pipeline never
//! touches the network. Subprocess children additionally get every ambient
//! `SOCKET_*` var removed (env-robustness) and `SOCKET_TELEMETRY_DISABLED=1`.
//! No test mutates this process's environment, so none of them need
//! `#[serial]` — each runs in its own tempdir.

#[path = "common/rollback_json.rs"]
mod rollback_json;

#[path = "common/hermetic.rs"]
mod hermetic;
#[path = "prebuilt_common/mod.rs"]
mod prebuilt_common;

async fn vendor_run(mut args: VendorArgs) -> i32 {
    let server = prebuilt_common::Server::project(&args.common.cwd);
    server.configure(&mut args.common);
    actual_vendor_run(args).await
}

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use socket_patch_cli::args::GlobalArgs;
use socket_patch_cli::commands::vendor::{run as actual_vendor_run, VendorArgs};
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;

#[path = "npm_e2e_common/manifestless.rs"]
mod npm_e2e_common;
#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;
#[path = "in_process_vendor/vlt.rs"]
mod vlt;
#[path = "vlt_vendor_common/mod.rs"]
mod vlt_vendor;

/// Canonical-grammar patch UUID — the vendor path layer validates the uuid
/// path level fail-closed, so fixtures must use the real shape.
const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
const PURL: &str = "pkg:npm/left-pad@1.3.0";
const ORIG_INDEX: &[u8] = b"module.exports = () => 'orig';\n";
const PATCHED_INDEX: &[u8] = b"module.exports = () => 'patched';\n";
const REG_RESOLVED: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
const REG_INTEGRITY: &str = "sha512-orig==";

/// Project-relative tarball path the npm backend must produce:
/// `.socket/vendor/<eco>/<patch-uuid>/<name>-<version>.tgz`.
fn rel_tgz() -> String {
    format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz")
}

// ───────────────────────────── fixture ─────────────────────────────

/// One self-contained npm project: root package.json, a v3 package-lock with
/// a registry-resolved `left-pad` entry, the installed package under
/// node_modules/, and a `.socket/` manifest + after-hash blob so vendor runs
/// fully offline.
struct NpmFixture {
    tmp: tempfile::TempDir,
    /// The lockfile bytes exactly as the fixture wrote them — the
    /// byte-identity oracle for dry-run / revert round-trips.
    original_lock: Vec<u8>,
    /// Manifest bytes as written (vendor must never touch the manifest).
    original_manifest: Vec<u8>,
    after_hash: String,
}

impl NpmFixture {
    fn root(&self) -> &Path {
        self.tmp.path()
    }
    fn lock_path(&self) -> PathBuf {
        self.root().join("package-lock.json")
    }
    fn lock_bytes(&self) -> Vec<u8> {
        std::fs::read(self.lock_path()).expect("read package-lock.json")
    }
    fn lock_value(&self) -> Value {
        serde_json::from_slice(&self.lock_bytes()).expect("lock parses")
    }
    fn manifest_path(&self) -> PathBuf {
        self.root().join(".socket/manifest.json")
    }
    fn vendor_dir(&self) -> PathBuf {
        self.root().join(".socket/vendor")
    }
    fn tgz_path(&self) -> PathBuf {
        self.root().join(rel_tgz())
    }
    fn marker_path(&self) -> PathBuf {
        self.root().join(format!(
            ".socket/vendor/npm/{UUID}/socket-patch.vendor.json"
        ))
    }
    fn state_path(&self) -> PathBuf {
        self.root().join(".socket/vendor/state.json")
    }
    fn installed_index(&self) -> PathBuf {
        self.root().join("node_modules/left-pad/index.js")
    }
}

/// The manifest patch record every fixture purl shares (same files map ⇒ one
/// staged blob satisfies the offline source check for all of them).
fn patch_record(before_hash: &str, after_hash: &str) -> Value {
    json!({
        "uuid": UUID,
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": {
            "package/index.js": { "beforeHash": before_hash, "afterHash": after_hash }
        },
        "vulnerabilities": {},
        "description": "synthetic vendor test patch",
        "license": "MIT",
        "tier": "free"
    })
}

/// Build the fixture with a manifest covering `manifest_purls` (each gets an
/// identical record). The installed package + lock entry always describe
/// `left-pad@1.3.0`.
fn npm_fixture_with_purls(manifest_purls: &[&str]) -> NpmFixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();

    // Installed package (original, unpatched bytes).
    let pkg = root.join("node_modules/left-pad");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        br#"{"name":"left-pad","version":"1.3.0"}"#,
    )
    .unwrap();
    std::fs::write(pkg.join("index.js"), ORIG_INDEX).unwrap();

    // Root project files. The lock is written pretty + 2-space indent +
    // trailing newline — the exact shape the production serializer emits —
    // so byte-identity assertions across vendor/revert are meaningful.
    std::fs::write(
        root.join("package.json"),
        br#"{"name":"fixture","version":"1.0.0","private":true}"#,
    )
    .unwrap();
    let lock = json!({
        "name": "fixture",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": true,
        "packages": {
            "": {
                "name": "fixture",
                "version": "1.0.0",
                "dependencies": { "left-pad": "^1.3.0" }
            },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": REG_RESOLVED,
                "integrity": REG_INTEGRITY,
                "license": "WTFPL"
            }
        }
    });
    let mut original_lock = serde_json::to_vec_pretty(&lock).unwrap();
    original_lock.push(b'\n');
    std::fs::write(root.join("package-lock.json"), &original_lock).unwrap();

    // Manifest + staged after-hash blob (offline source).
    let before_hash = compute_git_sha256_from_bytes(ORIG_INDEX);
    let after_hash = compute_git_sha256_from_bytes(PATCHED_INDEX);
    let mut patches = serde_json::Map::new();
    for purl in manifest_purls {
        patches.insert(purl.to_string(), patch_record(&before_hash, &after_hash));
    }
    let manifest = json!({ "patches": patches });
    let socket = root.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let mut original_manifest = serde_json::to_vec_pretty(&manifest).unwrap();
    original_manifest.push(b'\n');
    std::fs::write(socket.join("manifest.json"), &original_manifest).unwrap();
    std::fs::write(socket.join("blobs").join(&after_hash), PATCHED_INDEX).unwrap();

    NpmFixture {
        tmp,
        original_lock,
        original_manifest,
        after_hash,
    }
}

fn npm_fixture() -> NpmFixture {
    npm_fixture_with_purls(&[PURL])
}

/// In-process `VendorArgs` for the fixture: `json` suppresses interactive
/// prompts/human output, `offline` keeps the patch pipeline on the staged
/// local blobs (no network).
fn vendor_args(cwd: &Path) -> VendorArgs {
    VendorArgs {
        common: GlobalArgs {
            cwd: cwd.to_path_buf(),
            json: true,
            silent: true,
            offline: false,
            // flock guards are OFD-based: when a CONCURRENT test in this
            // binary forks a subprocess, the pre-exec child briefly holds
            // copies of every parent fd — including this test's just-dropped
            // lock fd — so back-to-back in-process runs can see their own
            // lock as "held" for the fork→exec window (observed as rare
            // release-only `lock_held` CI failures in the revert tests). A
            // short wait absorbs the window via the acquire loop's 100 ms
            // retry; a real deadlock still fails after the budget.
            lock_timeout: Some(5),
            ..GlobalArgs::default()
        },
        force: false,
        revert: false,
        check: false,
        local_repo: None,
        vex: Default::default(),
    }
}

// ───────────────────────── subprocess runner ─────────────────────────

/// Run the built `socket-patch` binary in the hermetic environment
/// (`tests/common/hermetic.rs`): the assertions must reflect the argv, not
/// the developer's shell. The builder also removes every flag-bound
/// `SOCKET_*` by name, so a toggle a parallel in-process test's
/// `apply_env_toggles` sets before the spawn is not inherited either (seen
/// on test-release: a hosted scan inherited SOCKET_OFFLINE=1 and refused to
/// run). Returns `(exit_code, stdout, stderr)`.
fn run_cli(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = hermetic::binary_command();
    cmd.args(args).current_dir(cwd);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let server = prebuilt_common::Server::project(cwd);
    if !args.contains(&"--api-url")
        && !args.contains(&"--vendor-url")
        && !extra_env.iter().any(|(k, _)| *k == "SOCKET_VENDOR_URL")
    {
        server.command(&mut cmd);
    }
    let out = cmd.output().expect("spawn socket-patch binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `vendor --json --offline --cwd <cwd> <extra...>` through the binary,
/// returning `(exit_code, parsed envelope)`.
fn vendor_cli(cwd: &Path, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["vendor", "--json", "--cwd", cwd.to_str().unwrap()];
    args.extend_from_slice(extra);
    let (code, stdout, stderr) = run_cli(cwd, &args, &[]);
    let env: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("vendor --json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    (code, env)
}

fn events(envelope: &Value) -> &Vec<Value> {
    envelope["events"].as_array().expect("events array")
}

/// The single event matching `action` (+ optional `errorCode`), or panic
/// with the envelope.
/// How many hosted pins the run wrote (`applied`) or, on a dry run, would
/// write (`verified`): the `details.mode: "hosted"` events (v5.0's
/// `redirect.redirected`).
fn hosted_pin_count(envelope: &Value) -> usize {
    events(envelope)
        .iter()
        .filter(|e| {
            e["details"]["mode"] == "hosted"
                && (e["action"] == "applied" || e["action"] == "verified")
        })
        .count()
}

/// The hosted `skipped` events as `{purl, reason}` rows (v5.0's
/// `redirect.skipped[]`: the reason is the event's `errorCode`).
fn hosted_skips(envelope: &Value) -> Vec<Value> {
    events(envelope)
        .iter()
        .filter(|e| e["details"]["mode"] == "hosted" && e["action"] == "skipped")
        .map(|e| json!({"purl": e["purl"], "reason": e["errorCode"]}))
        .collect()
}

fn find_event<'a>(envelope: &'a Value, action: &str, error_code: Option<&str>) -> &'a Value {
    events(envelope)
        .iter()
        .find(|e| e["action"] == action && error_code.is_none_or(|c| e["errorCode"] == c))
        .unwrap_or_else(|| {
            panic!("expected a `{action}` event (errorCode={error_code:?}) in:\n{envelope:#}")
        })
}

// ─────────────────────────────────────────────────────────────────────
// 1. end-to-end: vendor an installed npm package
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn vendor_npm_end_to_end() {
    let fx = npm_fixture();
    let code = vendor_run(vendor_args(fx.root())).await;
    assert_eq!(code, 0, "vendor must succeed");

    // Artifact: deterministic tarball at the contract path, plus the
    // informational marker beside it.
    assert!(fx.tgz_path().is_file(), "tarball at {}", rel_tgz());
    let marker: Value =
        serde_json::from_slice(&std::fs::read(fx.marker_path()).expect("marker written"))
            .expect("marker is JSON");
    assert_eq!(marker["purl"], PURL);
    assert_eq!(marker["patchUuid"], UUID);
    assert_eq!(marker["ecosystem"], "npm");

    // Ledger: the state entry carries the artifact facts and the VERBATIM
    // pre-vendor lock fragment (revert's only offline source of truth).
    let state: Value =
        serde_json::from_slice(&std::fs::read(fx.state_path()).expect("state.json written"))
            .expect("state.json is JSON");
    let entry = &state["entries"][PURL];
    assert_eq!(entry["ecosystem"], "npm");
    assert_eq!(entry["uuid"], UUID);
    assert_eq!(entry["artifact"]["path"], rel_tgz());
    let tgz = std::fs::read(fx.tgz_path()).unwrap();
    assert_eq!(
        entry["artifact"]["sha256"],
        hex::encode(Sha256::digest(&tgz)),
        "ledger sha256 must describe the tarball actually on disk"
    );
    let wiring = entry["wiring"].as_array().expect("wiring array");
    assert_eq!(wiring.len(), 1, "one rewritten lock instance");
    assert_eq!(wiring[0]["file"], "package-lock.json");
    assert_eq!(wiring[0]["action"], "rewritten");
    assert_eq!(
        wiring[0]["original"]["resolved"], REG_RESOLVED,
        "wiring must record the verbatim pre-vendor resolved URL"
    );
    assert_eq!(wiring[0]["original"]["integrity"], REG_INTEGRITY);

    // Lock rewrite: resolved → relative file: spec carrying the uuid path,
    // integrity → the RECOMPUTED tarball hash (a reused registry integrity
    // would let a warm npm cache install the unpatched bytes); the entry's
    // other fields are byte-preserved.
    let lock = fx.lock_value();
    let live = &lock["packages"]["node_modules/left-pad"];
    assert_eq!(live["resolved"], format!("file:{}", rel_tgz()));
    let integrity = live["integrity"].as_str().expect("integrity string");
    assert!(integrity.starts_with("sha512-"), "sri sha512: {integrity}");
    assert_ne!(integrity, REG_INTEGRITY, "integrity must be recomputed");
    assert_eq!(live["version"], "1.3.0", "version field preserved");
    assert_eq!(live["license"], "WTFPL", "license field preserved");
    // Untouched lock regions stay identical (root project entry).
    let original: Value = serde_json::from_slice(&fx.original_lock).unwrap();
    assert_eq!(lock["packages"][""], original["packages"][""]);

    // The manifest is read-only input; node_modules is NOT patched in place
    // (vendor patches a staged copy and packs it — the installed tree keeps
    // the original bytes until/unless `apply` runs).
    assert_eq!(
        std::fs::read(fx.manifest_path()).unwrap(),
        fx.original_manifest,
        "vendor must not touch the manifest"
    );
    assert_eq!(
        std::fs::read(fx.installed_index()).unwrap(),
        ORIG_INDEX,
        "vendor must not patch node_modules in place"
    );
}

// ─────────────────────────────────────────────────────────────────────
// 2. idempotent re-run
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn rerun_is_idempotent() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0, "first vendor");
    let lock_after_first = fx.lock_bytes();
    let tgz_first = std::fs::read(fx.tgz_path()).unwrap();
    let state_first = std::fs::read(fx.state_path()).unwrap();

    // Second run through the binary so the envelope is observable.
    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "re-run must exit 0: {env:#}");
    assert_eq!(env["status"], "success");
    assert_eq!(
        env["summary"]["applied"], 0,
        "nothing newly applied: {env:#}"
    );
    assert_eq!(env["summary"]["failed"], 0);
    assert_eq!(env["summary"]["skipped"], 1);
    // The in-sync re-run is a counted skip with reason `already_vendored`
    // (distinct from the `vendored` tag `apply` uses for vendor-owned
    // packages) — pin the actual contract.
    let skipped = find_event(&env, "skipped", Some("already_vendored"));
    assert_eq!(skipped["purl"], PURL);

    // NOTHING on disk churned.
    assert_eq!(fx.lock_bytes(), lock_after_first, "lock byte-stable");
    assert_eq!(
        std::fs::read(fx.tgz_path()).unwrap(),
        tgz_first,
        "tarball byte-stable (deterministic pack)"
    );
    assert_eq!(
        std::fs::read(fx.state_path()).unwrap(),
        state_first,
        "ledger byte-stable (no re-recorded originals)"
    );
}

// ─────────────────────────────────────────────────────────────────────
// 3. --dry-run writes nothing
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn dry_run_writes_nothing() {
    let fx = npm_fixture();
    let mut args = vendor_args(fx.root());
    args.common.dry_run = true;
    assert_eq!(vendor_run(args).await, 0, "dry-run must exit 0");

    assert!(
        !fx.vendor_dir().exists(),
        "--dry-run must not create .socket/vendor (no tarball, no state.json)"
    );
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock byte-identical");
    assert_eq!(
        std::fs::read(fx.manifest_path()).unwrap(),
        fx.original_manifest
    );
    assert_eq!(std::fs::read(fx.installed_index()).unwrap(), ORIG_INDEX);
}

/// `git init` `root` and write its `.gitignore`. `false` when git is not
/// installed (the probe has nothing to ask, so the test has nothing to
/// check).
fn git_project_ignoring(root: &Path, gitignore: &str) -> bool {
    if socket_patch_core::utils::process::resolve_tool("git").is_none() {
        return false;
    }
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    std::fs::write(root.join(".gitignore"), gitignore).unwrap();
    true
}

/// A `.gitignore` file rule that matches the vendor ledger (`state.json`,
/// `*.json`) would leave it out of the commit the run asks for, so every
/// other checkout has the lock wiring but no ledger and `rollback` fails
/// with `vendor_ledger_missing` (#1638). The run refuses before writing
/// anything, dry run included.
#[tokio::test]
async fn a_gitignored_ledger_refuses_before_any_write() {
    for (gitignore, rule) in [
        ("node_modules/\nstate.json\n", "state.json"),
        ("node_modules/\n*.json\n!package*.json\n", "*.json"),
        ("node_modules/\n**/state.json\n", "**/state.json"),
    ] {
        for dry_run in [false, true] {
            let fx = npm_fixture();
            if !git_project_ignoring(fx.root(), gitignore) {
                return;
            }
            let extra: &[&str] = if dry_run { &["--dry-run"] } else { &[] };
            let (code, env) = vendor_cli(fx.root(), extra);
            assert_eq!(code, 1, "{gitignore:?} dry_run={dry_run}: {env:#}");
            assert_eq!(env["error"]["code"], "vendor_ledger_gitignored", "{env:#}");
            let message = env["error"]["message"].as_str().unwrap();
            assert!(
                message.contains(".socket/vendor/state.json") && message.contains(rule),
                "the message names the ledger and the rule: {message}"
            );
            assert!(
                !fx.vendor_dir().exists(),
                "nothing is vendored for {gitignore:?}"
            );
            assert_eq!(fx.lock_bytes(), fx.original_lock, "lock byte-identical");
        }
    }
}

/// A rule that re-includes the ledger lets the run vendor as usual.
#[tokio::test]
async fn a_re_included_ledger_vendors() {
    let fx = npm_fixture();
    if !git_project_ignoring(
        fx.root(),
        "node_modules/\n*.json\n!package*.json\n!.socket/vendor/state.json\n",
    ) {
        return;
    }
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    assert!(fx.state_path().is_file());
    assert!(fx.tgz_path().is_file());
}

/// A ledger git already tracks keeps being committed whatever the ignore
/// rules say, so a re-run after a `*.json` rule lands is not refused.
#[tokio::test]
async fn a_tracked_ledger_is_not_refused() {
    let fx = npm_fixture();
    if !git_project_ignoring(fx.root(), "node_modules/\n") {
        return;
    }
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(fx.root())
        .args(["add", ".socket/vendor/state.json"])
        .status()
        .unwrap()
        .success());
    std::fs::write(fx.root().join(".gitignore"), "node_modules/\n*.json\n").unwrap();
    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "{env:#}");
}

// ─────────────────────────────────────────────────────────────────────
// 4. vendor → revert round-trip
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn revert_round_trip() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    assert_ne!(
        fx.lock_bytes(),
        fx.original_lock,
        "sanity: vendor actually rewired the lock"
    );

    let mut revert = vendor_args(fx.root());
    revert.revert = true;
    assert_eq!(vendor_run(revert).await, 0, "revert must exit 0");

    // The lock is restored to the EXACT original fixture bytes — revert
    // restores the recorded verbatim fragments, not a re-serialization
    // guess.
    assert_eq!(
        fx.lock_bytes(),
        fx.original_lock,
        "revert must restore the original lock byte-for-byte"
    );
    // The whole vendor tree is gone — artifacts, marker, state.json, the
    // eco level, and .socket/vendor itself (no empty-dir residue).
    assert!(
        !fx.vendor_dir().exists(),
        ".socket/vendor must be fully pruned after a complete revert"
    );

    // Second revert is a clean no-op: exit 0, ZERO events.
    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "second revert must exit 0: {env:#}");
    assert_eq!(env["status"], "success");
    assert!(
        events(&env).is_empty(),
        "nothing left to revert ⇒ no events: {env:#}"
    );
    assert_eq!(env["summary"]["removed"], 0);
}

/// #665: `npm uninstall left-pad` after vendoring deletes the lock entry
/// the wiring recorded, so nothing resolves through the vendored artifact
/// any more. `rollback` used to report that as drift, keep the artifact
/// and the ledger entry, and exit 1 on every run; `vendor --revert` then
/// "succeeded" without cleaning anything up. Now the first rollback drops
/// the unreferenced artifact and ledger entry, and every later run is a
/// clean exit 0.
#[tokio::test]
async fn rollback_after_dependency_removed_cleans_up_and_converges() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    assert!(fx.tgz_path().exists(), "sanity: vendored");

    // What `npm uninstall left-pad` leaves behind.
    let mut lock = fx.lock_value();
    let packages = lock["packages"].as_object_mut().unwrap();
    packages.remove("node_modules/left-pad");
    packages[""]["dependencies"] = json!({});
    let mut uninstalled = serde_json::to_vec_pretty(&lock).unwrap();
    uninstalled.push(b'\n');
    std::fs::write(fx.lock_path(), &uninstalled).unwrap();
    std::fs::remove_dir_all(fx.root().join("node_modules/left-pad")).unwrap();

    let cwd = fx.root().to_str().unwrap();
    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &["rollback", "--json", "--yes", "--offline", "--cwd", cwd],
        &[],
    );
    assert_eq!(code, 0, "rollback must succeed:\n{stdout}\n{stderr}");
    assert!(
        !stdout.contains("vendor_artifact_kept"),
        "nothing is kept:\n{stdout}"
    );
    assert!(
        !fx.vendor_dir().exists(),
        "the unreferenced artifact and ledger are cleaned up:\n{stdout}"
    );
    assert_eq!(fx.lock_bytes(), uninstalled, "the user's lock is untouched");

    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &["rollback", "--json", "--yes", "--offline", "--cwd", cwd],
        &[],
    );
    assert_eq!(code, 0, "a second rollback is a no-op:\n{stdout}\n{stderr}");
    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "{env:#}");
    assert!(events(&env).is_empty(), "nothing left to revert: {env:#}");
}

/// What `npm install left-pad@1.3.1` leaves behind after vendoring 1.3.0:
/// the same lock key, now resolving the new version from the registry.
fn upgrade_vendored_left_pad(fx: &NpmFixture) -> Vec<u8> {
    let mut lock = fx.lock_value();
    lock["packages"]["node_modules/left-pad"] = json!({
        "version": "1.3.1",
        "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
        "integrity": "sha512-upgraded=="
    });
    let mut upgraded = serde_json::to_vec_pretty(&lock).unwrap();
    upgraded.push(b'\n');
    std::fs::write(fx.lock_path(), &upgraded).unwrap();
    upgraded
}

/// #1155: moving a vendored package off its patched version (`npm install
/// left-pad@1.3.1`, a Dependabot bump) takes the vendored version out of
/// the lock graph just like `npm uninstall`. `rollback` used to call that
/// drift, keep the artifact and ledger entry and exit 1 on every run, so
/// `vendor --check` stayed red. Now the first rollback cleans up, leaves
/// the user's upgraded lock alone, and later runs are clean no-ops.
#[tokio::test]
async fn rollback_after_version_upgrade_cleans_up_and_converges() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let upgraded = upgrade_vendored_left_pad(&fx);

    let cwd = fx.root().to_str().unwrap();
    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &["rollback", "--json", "--yes", "--offline", "--cwd", cwd],
        &[],
    );
    assert_eq!(code, 0, "rollback must succeed:\n{stdout}\n{stderr}");
    assert!(
        !stdout.contains("vendor_artifact_kept") && !stdout.contains("drifted"),
        "nothing is kept as drift:\n{stdout}"
    );
    assert!(
        !fx.vendor_dir().exists(),
        "the unreferenced artifact and ledger are cleaned up:\n{stdout}"
    );
    assert_eq!(fx.lock_bytes(), upgraded, "the user's lock is untouched");

    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "{env:#}");
    assert!(events(&env).is_empty(), "nothing left to revert: {env:#}");
    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 0, "vendor --check is green again: {env:#}");
}

/// #1155, `remove` leg: it used to end on "drift-kept …; re-run `scan
/// --mode vendored` to normalize, then remove again", a remedy that
/// changes nothing. Now it reverts the entry and exits 0.
#[tokio::test]
async fn remove_after_version_upgrade_reverts_vendoring() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let upgraded = upgrade_vendored_left_pad(&fx);

    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &[
            "remove",
            PURL,
            "--json",
            "--offline",
            "--yes",
            "--cwd",
            fx.root().to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(code, 0, "remove must succeed:\n{stdout}\n{stderr}");
    let env: Value = serde_json::from_str(&stdout).unwrap();
    let reverted = find_event(&env, "removed", Some("vendor_reverted"));
    assert_eq!(reverted["purl"], PURL);
    assert!(!stdout.contains("drift-kept"), "{env:#}");
    assert!(!fx.vendor_dir().exists(), "vendor tree fully removed");
    assert_eq!(fx.lock_bytes(), upgraded, "the user's lock is untouched");
}

// ─────────────────────────────────────────────────────────────────────
// 5. revert works without a manifest
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn revert_works_without_manifest() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);

    // Simulate `remove`/manual deletion: the manifest is gone but the
    // committed ledger + artifacts remain. `--revert` derives everything
    // from state.json and must still restore.
    std::fs::remove_file(fx.manifest_path()).unwrap();

    let mut revert = vendor_args(fx.root());
    revert.revert = true;
    assert_eq!(
        vendor_run(revert).await,
        0,
        "revert must work without a manifest"
    );
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock restored");
    assert!(!fx.vendor_dir().exists(), "vendor tree removed");
}

// ─────────────────────────────────────────────────────────────────────
// 6. unsupported-ecosystem purls
// ─────────────────────────────────────────────────────────────────────

/// Contract behavior (CLI_CONTRACT.md "Vendor command contract"): a PURL of an
/// ecosystem `vendor` cannot vendor is a benign skip — it never fails the run,
/// and the supported npm patch still vendors. The exemplar is `pkg:jsr/...`
/// (Deno's JSR registry) — the one compiled-in ecosystem with no vendor
/// backend now that nuget and maven vendor (`vendor/path.rs` pins jsr as
/// having no vendor dir by design). The purl is recognized but not
/// vendorable → a `skipped` event carrying `vendor_unsupported_ecosystem`.
///
/// The jsr purl is never `applied`, the npm patch vendors, and the run
/// exits 0.
#[tokio::test]
async fn unsupported_ecosystem_purl_is_a_benign_skip() {
    let fx = npm_fixture_with_purls(&[PURL, "pkg:jsr/@std/path@1.0.0"]);
    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "benign skip must not fail the run: {env:#}");
    assert_eq!(env["status"], "success");
    let applied = find_event(&env, "applied", None);
    assert_eq!(applied["purl"], PURL);
    assert_eq!(env["summary"]["applied"], 1);

    let jsr_event = events(&env)
        .iter()
        .find(|e| e["purl"].as_str().is_some_and(|p| p.contains("jsr")))
        .cloned();
    // The jsr purl is never vendored.
    assert!(
        jsr_event.as_ref().is_none_or(|e| e["action"] != "applied"),
        "jsr purl must never be applied: {env:#}"
    );

    // Recognized but not vendorable ⇒ an explicit, informative skip.
    let ev = jsr_event.expect("jsr purl must produce an explicit skip event");
    assert_eq!(ev["action"], "skipped", "{env:#}");
    assert_eq!(ev["errorCode"], "vendor_unsupported_ecosystem", "{env:#}");

    assert!(fx.tgz_path().is_file(), "the npm patch still vendors");
}

// ─────────────────────────────────────────────────────────────────────
// 7. package not installed
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn package_absent_from_lockfile_fails() {
    // The manifest names a package that is nowhere in node_modules. The
    // user asked for it to be vendored and it wasn't — that is a partial
    // failure (exit 1), surfaced as a skipped event with the stable code.
    let fx = npm_fixture_with_purls(&["pkg:npm/ghost-pkg@9.9.9"]);
    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(
        code, 1,
        "an unsatisfiable manifest entry must exit 1: {env:#}"
    );
    assert_eq!(env["status"], "partialFailure");
    let skipped = find_event(&env, "failed", Some("vendor_lock_entry_not_found"));
    assert_eq!(skipped["purl"], "pkg:npm/ghost-pkg@9.9.9");
    assert!(
        !fx.vendor_dir().exists(),
        "nothing may be written for a package that isn't installed"
    );
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock untouched");
}

// ─────────────────────────────────────────────────────────────────────
// 8. reconcile: entries dropped from the manifest are auto-reverted
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn reconcile_drops_stale_entries() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    assert!(fx.tgz_path().is_file());

    // The patch is dropped from the manifest (e.g. `remove --skip-rollback`
    // ran, which deliberately leaves the vendoring in place, or the manifest
    // was hand-edited). The next vendor run must revert the now-stale entry
    // even though zero in-scope patches remain.
    std::fs::write(fx.manifest_path(), b"{\"patches\": {}}\n").unwrap();

    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "reconcile-only run must exit 0: {env:#}");
    let removed = find_event(&env, "removed", Some("vendor_reconciled"));
    assert_eq!(removed["purl"], PURL);

    assert!(
        !fx.vendor_dir().exists(),
        "the stale artifact (and the emptied vendor tree) must be gone"
    );
    assert_eq!(
        fx.lock_bytes(),
        fx.original_lock,
        "the lock must be restored to the pre-vendor registry fragment"
    );
}

// ─────────────────────────────────────────────────────────────────────
// 8b. reconcile: detached entries are exempt
// ─────────────────────────────────────────────────────────────────────

/// A detached entry (the shape every `scan --mode vendored` run writes) is
/// never manifest-tracked, so "absent from the manifest" is its normal state — reconcile must leave
/// it alone. Only `vendor --revert` or `remove` may undo it.
#[tokio::test]
async fn reconcile_leaves_detached_entries_alone() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let wired_lock = fx.lock_bytes();

    // Mark the entry detached (the shape `scan --mode vendored` writes)
    // and drop the patch from the manifest.
    let mut state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap())
        .expect("state.json is JSON");
    state["entries"][PURL]["detached"] = json!(true);
    std::fs::write(fx.state_path(), serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    std::fs::write(fx.manifest_path(), b"{\"patches\": {}}\n").unwrap();

    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "detached-only run must exit 0: {env:#}");
    assert!(
        !events(&env)
            .iter()
            .any(|e| e["errorCode"] == "vendor_reconciled"),
        "a detached entry must never be reconcile-reverted: {env:#}"
    );
    assert!(fx.tgz_path().is_file(), "artifact must survive");
    assert_eq!(fx.lock_bytes(), wired_lock, "wiring must survive");
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert!(
        state["entries"][PURL].is_object(),
        "ledger entry must survive: {state:#}"
    );

    // `--revert` is still the detached entry's exit path.
    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "revert must undo detached entries: {env:#}");
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock restored");
    assert!(!fx.vendor_dir().exists(), "vendor tree removed");
}

// ─────────────────────────────────────────────────────────────────────
// 8c. re-vendor under a new patch uuid
// ─────────────────────────────────────────────────────────────────────

/// Re-vendoring after the manifest moved to a newer patch uuid (the
/// `scan --mode vendored` auto-update path) must (a) rewire the lock at the new
/// uuid, (b) remove the old uuid's now-orphaned artifact dir, and (c) carry
/// the pre-vendor lock fragment forward so a later `--revert` still
/// restores the registry spelling byte-for-byte.
#[tokio::test]
async fn revendor_new_uuid_cleans_stale_artifact_and_still_reverts() {
    const UUID2: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let old_uuid_dir = fx.root().join(format!(".socket/vendor/npm/{UUID}"));
    assert!(old_uuid_dir.is_dir());

    // The manifest record moves to a newer patch uuid (same files/hashes —
    // the staged blob is keyed by content hash, not uuid).
    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(fx.manifest_path()).unwrap()).unwrap();
    manifest["patches"][PURL]["uuid"] = json!(UUID2);
    std::fs::write(
        fx.manifest_path(),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "re-vendor must succeed: {env:#}");
    let applied = find_event(&env, "applied", None);
    assert_eq!(applied["purl"], PURL);
    let stale = find_event(&env, "removed", Some("vendor_stale_artifact_removed"));
    assert_eq!(stale["purl"], PURL);

    assert!(
        !old_uuid_dir.exists(),
        "the old uuid's artifact dir is an orphan and must be removed"
    );
    let new_tgz = fx
        .root()
        .join(format!(".socket/vendor/npm/{UUID2}/left-pad-1.3.0.tgz"));
    assert!(new_tgz.is_file(), "artifact re-vendored under the new uuid");
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert_eq!(state["entries"][PURL]["uuid"], UUID2);
    let lock_text = String::from_utf8(fx.lock_bytes()).unwrap();
    assert!(
        lock_text.contains(UUID2) && !lock_text.contains(UUID),
        "lock must point at the new uuid only"
    );

    // The pre-vendor registry fragment was recorded by the FIRST vendor run;
    // the re-vendor rewrote our own wiring (original: None from the backend)
    // and must have carried the true original forward.
    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "revert after re-vendor must succeed: {env:#}");
    assert_eq!(
        fx.lock_bytes(),
        fx.original_lock,
        "revert must restore the pre-vendor registry fragment byte-for-byte"
    );
    assert!(!fx.vendor_dir().exists(), "vendor tree fully pruned");
}

// ─────────────────────────────────────────────────────────────────────
// 8c'. a superseding patch the service has not built keeps the old one
// ─────────────────────────────────────────────────────────────────────

/// #954: the package is vendored at `UUID`, then its patch moves to `UUID2`
/// whose prebuilt artifact the service has not built (`pending_build`) or
/// cannot serve (`build_failed`, `not_found`). The older vendoring is still
/// in force — nothing is touched — so the run keeps it and reports a skip
/// under the unserved code (exit 0), the way hosted mode keeps its pin,
/// instead of failing every re-run until the server builds the artifact.
#[tokio::test]
async fn superseding_patch_without_a_served_artifact_keeps_the_vendored_one() {
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    const UUID2: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
    for (status, code) in [
        ("pending_build", "vendor_prebuilt_pending"),
        ("build_failed", "vendor_prebuilt_unavailable"),
        ("not_found", "vendor_prebuilt_unavailable"),
    ] {
        let fx = npm_fixture();
        assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
        let wired_lock = fx.lock_bytes();
        let state_before = std::fs::read(fx.state_path()).unwrap();

        let mut manifest: Value =
            serde_json::from_slice(&std::fs::read(fx.manifest_path()).unwrap()).unwrap();
        manifest["patches"][PURL]["uuid"] = json!(UUID2);
        std::fs::write(
            fx.manifest_path(),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/(patch|patches)/package$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "results": { UUID2: { "status": status } } })),
            )
            .mount(&server)
            .await;
        let uri = server.uri();
        let (code_out, env) = vendor_cli(
            fx.root(),
            &[
                "--api-url",
                &uri,
                "--vendor-url",
                &uri,
                "--api-token",
                "sktsec_placeholder_value_for_tests_api",
                "--org",
                "acme",
                "--lock-timeout",
                "5",
            ],
        );
        assert_eq!(code_out, 0, "{status}: the older patch is kept: {env:#}");
        let skipped = find_event(&env, "skipped", Some(code));
        assert_eq!(skipped["purl"], PURL);
        assert!(
            skipped.to_string().contains(UUID) && skipped.to_string().contains(UUID2),
            "{status}: names the kept and the unserved patch: {skipped}"
        );
        assert_eq!(env["summary"]["failed"], 0, "{status}: {env:#}");
        assert_eq!(fx.lock_bytes(), wired_lock, "{status}: wiring untouched");
        assert_eq!(
            std::fs::read(fx.state_path()).unwrap(),
            state_before,
            "{status}: ledger untouched"
        );
        assert!(fx.tgz_path().is_file(), "{status}: old artifact kept");
    }
}

/// The #954 skip keeps only an older vendoring that is still wired: once a
/// relock dropped its `file:.socket/vendor/...` reference the package is
/// patched in neither mode, so the unserved upgrade still fails (the
/// `vendor --check` liveness verdict) instead of claiming the old patch.
#[tokio::test]
async fn superseding_patch_without_a_served_artifact_fails_when_the_old_one_is_unwired() {
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    const UUID2: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    // A relock: the lock no longer references the vendored artifact.
    std::fs::write(fx.lock_path(), &fx.original_lock).unwrap();

    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(fx.manifest_path()).unwrap()).unwrap();
    manifest["patches"][PURL]["uuid"] = json!(UUID2);
    std::fs::write(
        fx.manifest_path(),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/(patch|patches)/package$"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "results": { UUID2: { "status": "pending_build" } } })),
        )
        .mount(&server)
        .await;
    let uri = server.uri();
    let (code, env) = vendor_cli(
        fx.root(),
        &[
            "--api-url",
            &uri,
            "--vendor-url",
            &uri,
            "--api-token",
            "sktsec_placeholder_value_for_tests_api",
            "--org",
            "acme",
            "--lock-timeout",
            "5",
        ],
    );
    assert_eq!(code, 1, "an unwired older patch is not kept: {env:#}");
    let failed = find_event(&env, "failed", None);
    assert_eq!(failed["purl"], PURL);
    assert!(failed.to_string().contains("still building"), "{failed}");
    assert!(
        events(&env)
            .iter()
            .all(|e| e["errorCode"] != "vendor_prebuilt_pending"),
        "no unserved marker leaks out of a real failure: {env:#}"
    );
}

/// The #954 skip is only for a package vendored at ANOTHER patch: a first
/// vendor whose artifact is still building has nothing to keep and fails.
#[tokio::test]
async fn unserved_first_vendor_still_fails() {
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let fx = npm_fixture();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/(patch|patches)/package$"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "results": { UUID: { "status": "pending_build" } } })),
        )
        .mount(&server)
        .await;
    let uri = server.uri();
    let (code, env) = vendor_cli(
        fx.root(),
        &[
            "--api-url",
            &uri,
            "--vendor-url",
            &uri,
            "--api-token",
            "sktsec_placeholder_value_for_tests_api",
            "--org",
            "acme",
            "--lock-timeout",
            "5",
        ],
    );
    assert_eq!(code, 1, "{env:#}");
    let failed = find_event(&env, "failed", None);
    assert!(failed.to_string().contains("still building"), "{failed}");
    assert!(
        events(&env)
            .iter()
            .all(|e| e["errorCode"] != "vendor_prebuilt_pending"),
        "no unserved marker leaks out of a real failure: {env:#}"
    );
    assert_eq!(fx.lock_bytes(), fx.original_lock);
}

// ─────────────────────────────────────────────────────────────────────
// 8d. re-vendor under a new patch uuid — yarn berry
// ─────────────────────────────────────────────────────────────────────

/// The yarn-berry variant of 8c. Berry's lock wiring key is the `file:`
/// locator key, which EMBEDS the patch uuid — so the carry-forward that
/// keeps the pre-vendor registry fragment across a patch update must match
/// wiring records uuid-agnostically. Without that, the re-vendored entry
/// keeps `original: null`, and a later `--revert` deletes the artifact dir
/// while leaving the dangling `file:` lock entry in place (a permanently
/// broken `yarn install --immutable`).
#[tokio::test]
async fn revendor_new_uuid_carries_original_forward_yarn_berry() {
    const UUID2: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
    const BERRY_PKG: &str = r#"{
  "name": "berry-fixture",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "left-pad": "1.3.0"
  }
}
"#;
    let berry_lock: String = format!(
        "# This file is generated by running \"yarn install\" inside your project.\n\
         # Manual changes might be lost - proceed with caution!\n\n\
         __metadata:\n  version: 8\n  cacheKey: 10c0\n\n\
         \"left-pad@npm:1.3.0\":\n  version: 1.3.0\n  \
         resolution: \"left-pad@npm:1.3.0\"\n  checksum: 10c0/{}\n  \
         languageName: node\n  linkType: hard\n\n\
         \"berry-fixture@workspace:.\":\n  version: 0.0.0-use.local\n  \
         resolution: \"berry-fixture@workspace:.\"\n  dependencies:\n    \
         left-pad: \"npm:1.3.0\"\n  languageName: unknown\n  linkType: soft\n",
        "3".repeat(128)
    );

    // Berry project fixture: package.json + berry yarn.lock + .yarnrc.yml +
    // installed copy + offline manifest/blob (same staging as npm_fixture).
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let pkg = root.join("node_modules/left-pad");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        br#"{"name":"left-pad","version":"1.3.0"}"#,
    )
    .unwrap();
    std::fs::write(pkg.join("index.js"), ORIG_INDEX).unwrap();
    std::fs::write(root.join("package.json"), BERRY_PKG).unwrap();
    std::fs::write(root.join("yarn.lock"), &berry_lock).unwrap();
    std::fs::write(
        root.join(".yarnrc.yml"),
        "nodeLinker: node-modules\nenableGlobalCache: true\n",
    )
    .unwrap();
    let before_hash = compute_git_sha256_from_bytes(ORIG_INDEX);
    let after_hash = compute_git_sha256_from_bytes(PATCHED_INDEX);
    let manifest = json!({ "patches": { PURL: patch_record(&before_hash, &after_hash) } });
    std::fs::create_dir_all(root.join(".socket/blobs")).unwrap();
    std::fs::write(
        root.join(".socket/manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(root.join(".socket/blobs").join(&after_hash), PATCHED_INDEX).unwrap();

    // First vendor (uuid A): the ledger's lock record carries the verbatim
    // pre-vendor registry entry.
    assert_eq!(vendor_run(vendor_args(root)).await, 0, "first vendor");
    let state_path = root.join(".socket/vendor/state.json");
    let lock_wiring = |state: &Value| -> Value {
        state["entries"][PURL]["wiring"]
            .as_array()
            .expect("wiring array")
            .iter()
            .find(|w| w["kind"] == "yarn_berry_lock_entry")
            .expect("berry lock wiring record")
            .clone()
    };
    let state: Value = serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    let registry_original = lock_wiring(&state)["original"].clone();
    assert_eq!(
        registry_original[0], "\"left-pad@npm:1.3.0\":",
        "first vendor records the registry entry: {registry_original:#}"
    );

    // The manifest record moves to a newer patch uuid.
    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(root.join(".socket/manifest.json")).unwrap())
            .unwrap();
    manifest["patches"][PURL]["uuid"] = json!(UUID2);
    std::fs::write(
        root.join(".socket/manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let (code, env) = vendor_cli(root, &[]);
    assert_eq!(code, 0, "re-vendor must succeed: {env:#}");
    let state: Value = serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(state["entries"][PURL]["uuid"], UUID2);
    assert!(
        !root.join(format!(".socket/vendor/npm/{UUID}")).exists(),
        "old uuid dir swept"
    );
    // THE regression: the re-vendored lock record (whose key now embeds
    // uuid B) must have regained the registry original recorded under the
    // uuid-A key.
    assert_eq!(
        lock_wiring(&state)["original"],
        registry_original,
        "the pre-vendor registry fragment must survive the uuid change: {state:#}"
    );

    // And revert must restore BOTH files byte-for-byte — pre-fix it leaves
    // a `file:` lock entry pointing at the deleted uuid-B artifact.
    let (code, env) = vendor_cli(root, &["--revert"]);
    assert_eq!(code, 0, "revert after re-vendor: {env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("yarn.lock")).unwrap(),
        berry_lock,
        "yarn.lock restored to the pristine registry entry byte-for-byte"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("package.json")).unwrap(),
        BERRY_PKG,
        "package.json restored (resolutions table dropped)"
    );
    assert!(!root.join(".socket/vendor").exists(), "vendor tree pruned");
}

// ─────────────────────────────────────────────────────────────────────
// 8e. yarn berry on the Windows file shapes: CRLF, BOM, mixed endings
// ─────────────────────────────────────────────────────────────────────

/// The berry root manifest the way yarn pretty-prints it (LF form).
const BERRY_WIN_PKG: &str = r#"{
  "name": "berry-win",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "left-pad": "1.3.0"
  }
}
"#;

/// The matching yarn 4 lock (LF form).
fn berry_win_lock() -> String {
    format!(
        "# This file is generated by running \"yarn install\" inside your project.\n\
         # Manual changes might be lost - proceed with caution!\n\n\
         __metadata:\n  version: 8\n  cacheKey: 10c0\n\n\
         \"berry-win@workspace:.\":\n  version: 0.0.0-use.local\n  \
         resolution: \"berry-win@workspace:.\"\n  dependencies:\n    \
         left-pad: \"npm:1.3.0\"\n  languageName: unknown\n  linkType: soft\n\n\
         \"left-pad@npm:1.3.0\":\n  version: 1.3.0\n  \
         resolution: \"left-pad@npm:1.3.0\"\n  checksum: 10c0/{}\n  \
         languageName: node\n  linkType: hard\n",
        "3".repeat(128)
    )
}

/// `text` in the Windows shape yarn berry writes (`os.EOL` = CRLF for a
/// file it creates or first pretty-prints), optionally BOM'd by an editor.
fn windows_shape(text: &str, bom: bool) -> String {
    format!(
        "{}{}",
        if bom { "\u{feff}" } else { "" },
        text.replace('\n', "\r\n")
    )
}

/// A berry project (root manifest + lock as given, `.yarnrc.yml`, the
/// installed copy) plus the offline manifest + blob `vendor` reads.
fn stage_berry_project(root: &Path, pkg: &str, lock: &str) {
    let installed = root.join("node_modules/left-pad");
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::write(
        installed.join("package.json"),
        br#"{"name":"left-pad","version":"1.3.0"}"#,
    )
    .unwrap();
    std::fs::write(installed.join("index.js"), ORIG_INDEX).unwrap();
    std::fs::write(root.join("package.json"), pkg).unwrap();
    std::fs::write(root.join("yarn.lock"), lock).unwrap();
    std::fs::write(
        root.join(".yarnrc.yml"),
        "nodeLinker: node-modules\r\nenableGlobalCache: false\r\n",
    )
    .unwrap();
    let before_hash = compute_git_sha256_from_bytes(ORIG_INDEX);
    let after_hash = compute_git_sha256_from_bytes(PATCHED_INDEX);
    let manifest = json!({ "patches": { PURL: patch_record(&before_hash, &after_hash) } });
    std::fs::create_dir_all(root.join(".socket/blobs")).unwrap();
    std::fs::write(
        root.join(".socket/manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(root.join(".socket/blobs").join(&after_hash), PATCHED_INDEX).unwrap();
}

/// yarn berry writes BOTH files CRLF on Windows (a new lock and the
/// manifest it first pretty-prints get `os.EOL`). Vendoring must keep each
/// file's layout — CRLF, BOM, trailing newline — so the wired pair is what
/// yarn itself would have written; the re-run is byte-stable; and
/// `vendor --revert` restores both files byte-for-byte (the Windows CI
/// failure this pins: the revert wrote package.json back LF).
#[tokio::test]
async fn berry_crlf_and_bom_vendor_and_revert_round_trip_byte_exact() {
    for bom in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (pkg, lock) = (
            windows_shape(BERRY_WIN_PKG, bom),
            windows_shape(&berry_win_lock(), bom),
        );
        stage_berry_project(root, &pkg, &lock);

        let (code, env) = vendor_cli(root, &[]);
        assert_eq!(code, 0, "bom={bom}: vendor: {env:#}");
        assert_eq!(env["summary"]["applied"], 1, "bom={bom}: {env:#}");
        for rel in ["package.json", "yarn.lock"] {
            let text = std::fs::read_to_string(root.join(rel)).unwrap();
            assert_eq!(
                text.matches('\n').count(),
                text.matches("\r\n").count(),
                "bom={bom}: {rel} keeps CRLF: {text:?}"
            );
            assert_eq!(text.starts_with('\u{feff}'), bom, "bom={bom}: {rel} BOM");
            assert!(
                text.contains(".socket/vendor/npm/"),
                "bom={bom}: {rel} wired"
            );
        }
        let wired: Vec<Vec<u8>> = ["package.json", "yarn.lock"]
            .iter()
            .map(|rel| std::fs::read(root.join(rel)).unwrap())
            .collect();

        let (code, env) = vendor_cli(root, &[]);
        assert_eq!(code, 0, "bom={bom}: re-vendor: {env:#}");
        for (rel, bytes) in ["package.json", "yarn.lock"].iter().zip(&wired) {
            assert_eq!(
                &std::fs::read(root.join(rel)).unwrap(),
                bytes,
                "bom={bom}: re-vendor leaves {rel} byte-identical"
            );
        }

        let (code, env) = vendor_cli(root, &["--revert"]);
        assert_eq!(code, 0, "bom={bom}: revert: {env:#}");
        assert_eq!(
            std::fs::read_to_string(root.join("package.json")).unwrap(),
            pkg,
            "bom={bom}: package.json restored byte-for-byte"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("yarn.lock")).unwrap(),
            lock,
            "bom={bom}: yarn.lock restored byte-for-byte"
        );
        assert!(!root.join(".socket/vendor").exists(), "bom={bom}: pruned");
    }
}

/// A berry lock or root manifest whose line endings MIX CRLF and LF has no
/// single style to keep (and yarn itself rejects such a lock under
/// `--immutable`): the package fails with the dedicated code before any
/// write, both files byte-identical and no vendor tree created.
#[tokio::test]
async fn berry_mixed_line_endings_fail_closed_with_code() {
    let crlf_lock = windows_shape(&berry_win_lock(), false);
    let crlf_pkg = windows_shape(BERRY_WIN_PKG, false);
    let mixed = |crlf: &str| crlf.replacen("\r\n", "\n", 1);
    for (label, pkg, lock) in [
        ("mixed lock", crlf_pkg.clone(), mixed(&crlf_lock)),
        ("mixed package.json", mixed(&crlf_pkg), crlf_lock.clone()),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        stage_berry_project(root, &pkg, &lock);
        let (code, env) = vendor_cli(root, &[]);
        assert_eq!(code, 1, "{label}: {env:#}");
        let failed = find_event(&env, "failed", Some("vendor_yarn_berry_mixed_line_endings"));
        assert!(
            failed.to_string().contains("yarn install"),
            "{label}: the remedy is named: {failed}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("package.json")).unwrap(),
            pkg,
            "{label}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("yarn.lock")).unwrap(),
            lock,
            "{label}"
        );
        assert!(!root.join(".socket/vendor").exists(), "{label}");
    }
}

/// #975: a Yarn 2 → Yarn 4 migration that switched `nodeLinker` away from
/// `pnp` keeps the old `.pnp.js` (yarn 4 never deletes it). Yarn ignores
/// it, so vendor must too: the configured linker decides, not the file.
#[tokio::test]
async fn berry_stale_pnp_loader_under_non_pnp_linker_vendors() {
    for linker in ["node-modules", "pnpm"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        stage_berry_project(root, BERRY_WIN_PKG, &berry_win_lock());
        std::fs::write(
            root.join(".yarnrc.yml"),
            format!("nodeLinker: {linker}\nenableGlobalCache: false\n"),
        )
        .unwrap();
        std::fs::write(root.join(".pnp.js"), "// stale Yarn 2 loader\n").unwrap();
        let (code, env) = vendor_cli(root, &[]);
        assert_eq!(code, 0, "{linker}: {env:#}");
        assert_eq!(env["summary"]["applied"], 1, "{linker}: {env:#}");
        assert!(
            std::fs::read_to_string(root.join("yarn.lock"))
                .unwrap()
                .contains(".socket/vendor/npm/"),
            "{linker}: wired"
        );
    }
}

/// #539: a lock-only checkout of a Plug'n'Play project (`nodeLinker: pnp`,
/// or no `nodeLinker` at all, berry's default) has no loader file yet. The
/// configured linker makes it PnP all the same, so vendor refuses up front,
/// as it does once `yarn install` writes `.pnp.cjs`, instead of wiring a
/// project every later re-run refuses. Nothing is written.
#[tokio::test]
async fn berry_lock_only_pnp_project_refused_up_front() {
    for (label, yarnrc) in [
        (
            "explicit pnp",
            Some("nodeLinker: pnp\nenableGlobalCache: false\n"),
        ),
        ("default linker", Some("enableGlobalCache: false\n")),
        ("no yarnrc", None),
        // #1100: yarn expands the reference to `pnp`.
        (
            "interpolated pnp",
            Some("nodeLinker: \"${SOCKET_PATCH_T1100_UNSET:-pnp}\"\nenableGlobalCache: false\n"),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let lock = berry_win_lock();
        stage_berry_project(root, BERRY_WIN_PKG, &lock);
        match yarnrc {
            Some(rc) => std::fs::write(root.join(".yarnrc.yml"), rc).unwrap(),
            None => std::fs::remove_file(root.join(".yarnrc.yml")).unwrap(),
        }
        for run in ["lock-only", "after install"] {
            if run == "after install" {
                std::fs::write(root.join(".pnp.cjs"), "/* pnp */\n").unwrap();
            }
            let (code, env) = vendor_cli(root, &[]);
            assert_eq!(code, 1, "{label} {run}: {env:#}");
            let failed = find_event(&env, "failed", Some("vendor_yarn_berry_unsupported"));
            assert!(
                failed.to_string().contains("Plug'n'Play"),
                "{label} {run}: {failed}"
            );
            assert_eq!(
                std::fs::read_to_string(root.join("package.json")).unwrap(),
                BERRY_WIN_PKG,
                "{label} {run}"
            );
            assert_eq!(
                std::fs::read_to_string(root.join("yarn.lock")).unwrap(),
                lock,
                "{label} {run}"
            );
            assert!(!root.join(".socket/vendor").exists(), "{label} {run}");
        }
    }
}

/// #1611: yarn 4 loads the project's `injectEnvironmentFiles` (`.env.yarn`
/// by default) before it expands `${NAME}` in `.yarnrc.yml`, so a linker
/// that a `.env.yarn` variable turns into `node-modules` is not PnP:
/// vendor wires the project instead of refusing it. An emptied
/// `injectEnvironmentFiles` loads nothing, and the fallback (`pnp`) is
/// refused as before.
#[tokio::test]
async fn berry_env_file_linker_decides_vendoring() {
    const RC: &str = "nodeLinker: \"${SOCKET_PATCH_T1611_VL:-pnp}\"\nenableGlobalCache: false\n";
    for (label, rc_extra, file, vendors) in [
        ("default .env.yarn", "", ".env.yarn", true),
        (
            "custom file",
            "injectEnvironmentFiles: [\".env.custom\"]\n",
            ".env.custom",
            true,
        ),
        (
            "emptied list",
            "injectEnvironmentFiles: []\n",
            ".env.yarn",
            false,
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        stage_berry_project(root, BERRY_WIN_PKG, &berry_win_lock());
        std::fs::write(root.join(".yarnrc.yml"), format!("{RC}{rc_extra}")).unwrap();
        std::fs::write(root.join(file), "SOCKET_PATCH_T1611_VL=node-modules\n").unwrap();
        let (code, env) = vendor_cli(root, &[]);
        let wired = std::fs::read_to_string(root.join("yarn.lock"))
            .unwrap()
            .contains(".socket/vendor/npm/");
        if vendors {
            assert_eq!(code, 0, "{label}: {env:#}");
            assert_eq!(env["summary"]["applied"], 1, "{label}: {env:#}");
            assert!(wired, "{label}: wired");
        } else {
            assert_eq!(code, 1, "{label}: {env:#}");
            find_event(&env, "failed", Some("vendor_yarn_berry_unsupported"));
            assert!(!wired, "{label}: not wired");
        }
    }
}

/// Mount the hosted-mode API (batch discovery, per-package search, a granted
/// reference carrying the yarn-berry-zip checksum, the patch view) for the
/// berry takeover legs. Returns the hosted tarball URL.
async fn mount_berry_hosted_api(server: &wiremock::MockServer) -> String {
    mount_berry_hosted_api_opts(server, true).await
}

/// [`mount_berry_hosted_api`], with the grant's `yarn-berry-zip` artifact
/// (the `yarnBerry10c0` cache checksum) present or not. Vendored mode only
/// uses the `tarball` artifact, so a vendorable grant can lack it.
async fn mount_berry_hosted_api_opts(server: &wiremock::MockServer, berry_zip: bool) -> String {
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, ResponseTemplate};
    let org = "test-org";
    let hosted_url = format!(
        "{}/patch/npm/left-pad/1.3.0/44444444-4444-4444-8444-444444444444/{UUID}/left-pad-1.3.0.tgz",
        server.uri()
    );
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{org}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{ "purl": PURL, "patches": [{
                "uuid": UUID, "purl": PURL, "tier": "free", "cveIds": [], "ghsaIds": [],
                "severity": "high", "title": "berry takeover fixture"
            }]}],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{org}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "patches": [{
                "uuid": UUID, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    let mut artifacts = vec![json!({ "kind": "tarball", "url": hosted_url,
                                    "integrity": { "sha512": "sha512-unused-by-berry==",
                                                   "sha1": "5ba15ba15ba15ba15ba15ba15ba15ba15ba15ba1" } })];
    if berry_zip {
        artifacts.push(json!({ "kind": "yarn-berry-zip", "url": hosted_url,
            "integrity": { "yarnBerry10c0": format!("10c0/{}", "7".repeat(128)) } }));
    }
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{org}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": { UUID: {
                "status": "granted", "url": hosted_url, "purl": PURL,
                "artifacts": artifacts,
                "registryOverride": null
            }}
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{org}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uuid": UUID, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
            "files": { "package/index.js": {
                "beforeHash": compute_git_sha256_from_bytes(ORIG_INDEX),
                "afterHash": compute_git_sha256_from_bytes(PATCHED_INDEX),
            }},
            "vulnerabilities": {},
            "description": "x", "license": "MIT", "tier": "free"
        })))
        .mount(server)
        .await;
    hosted_url
}

/// `scan --mode hosted --json --yes` through the binary.
fn hosted_scan_cli(root: &Path, api_url: &str) -> (i32, Value) {
    let (code, stdout, stderr) = run_cli(
        root,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            root.to_str().unwrap(),
            "--api-url",
            api_url,
            "--org",
            "test-org",
            "--api-token",
            "fake-token",
        ],
        &[],
    );
    let env: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "scan --mode hosted --json must emit JSON: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
    });
    (code, env)
}

/// A single-package npm tarball (`package/package.json` + `package/index.js`)
/// — the pristine bytes a mock registry serves for the upstream restore.
fn npm_tgz(name: &str, version: &str, index: &[u8]) -> Vec<u8> {
    let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(enc);
    let manifest = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
    for (path, bytes) in [
        ("package/package.json", manifest.as_bytes()),
        ("package/index.js", index),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, path, bytes).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

/// `sha512-<base64>` SRI of `bytes`.
fn sri_sha512(bytes: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Sha512;
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(bytes))
    )
}

/// Mount the npm registry surface the v5 upstream restore reads
/// (`SOCKET_NPM_REGISTRY`): `GET /<name>/<version>` (the version document)
/// and the tarball it names. Returns the dist `(tarball, integrity)`.
async fn mount_npm_registry(
    server: &wiremock::MockServer,
    name: &str,
    version: &str,
    tgz: Vec<u8>,
) -> (String, String) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let tarball_path = format!("/{name}/-/{name}-{version}.tgz");
    let tarball = format!("{}{tarball_path}", server.uri());
    let integrity = sri_sha512(&tgz);
    Mock::given(method("GET"))
        .and(path(format!("/upstream/npm/{UUID}.json")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": name, "version": version, "integrity": integrity,
            "yarnBerry10c0": socket_patch_core::vendor::test_support::service_fixture::berry_checksum(&tgz, name).unwrap()
        }))).mount(server).await;
    Mock::given(method("GET"))
        .and(path(format!("/{name}/{version}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": name,
            "version": version,
            "dist": { "tarball": tarball, "integrity": integrity }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(tarball_path))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tgz))
        .mount(server)
        .await;
    (tarball, integrity)
}

/// The env that points a run's hosted recognition (`SOCKET_PATCH_SERVER_URL`)
/// and upstream restore (`SOCKET_NPM_REGISTRY`) at the mocks, anonymous.
fn online_env(registry: &str, patch_server: &str) -> [(&'static str, String); 3] {
    [
        ("SOCKET_NO_API_TOKEN", "1".to_string()),
        ("SOCKET_NPM_REGISTRY", registry.to_string()),
        ("SOCKET_PATCH_SERVER_URL", patch_server.to_string()),
    ]
}

/// `vendor --json --cwd <cwd> <extra...>` ONLINE against the mock registry
/// / patch server (the takeover's upstream restore needs the registry).
fn vendor_online_cli(
    cwd: &Path,
    registry: &str,
    patch_server: &str,
    extra: &[&str],
) -> (i32, Value) {
    let mut args = vec!["vendor", "--json", "--cwd", cwd.to_str().unwrap()];
    args.extend_from_slice(extra);
    let env = online_env(registry, patch_server);
    let mut env: Vec<(&str, &str)> = env
        .iter()
        .filter(|(k, v)| !(*k == "SOCKET_PATCH_SERVER_URL" && v == "https://patch.socket.dev"))
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    if patch_server != "https://patch.socket.dev" {
        env.push(("SOCKET_VENDOR_URL", patch_server));
    }
    let (code, stdout, stderr) = run_cli(cwd, &args, &env);
    let envelope: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("vendor --json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    (code, envelope)
}

/// `lock` with its (single) berry `checksum: 10c0/<hex>` value swapped for
/// the fixture's placeholder, plus the value found — the upstream restore
/// re-derives the checksum from the registry tarball, so a byte comparison
/// against the pristine fixture compares everything else.
fn split_berry_checksum(lock: &str) -> (String, String) {
    let re = regex::Regex::new(r"checksum: (10c0/[0-9a-f]{128})").unwrap();
    let found = re
        .captures(lock)
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| panic!("no 10c0 checksum in {lock:?}"));
    let normalized = re
        .replace(lock, format!("checksum: 10c0/{}", "3".repeat(128)).as_str())
        .into_owned();
    (normalized, found)
}

/// Mode takeovers on the Windows shapes, both directions, hermetic. Hosted →
/// vendored: `vendor` ejects the CRLF hosted pin, restoring its upstream registry
/// entry (v5: re-resolved from the registry, no ledger) before wiring, and
/// `vendor --revert` then lands on the upstream CRLF + BOM pair — not the
/// hosted URL. Vendored → hosted: `scan --mode hosted` reverts the vendored
/// pair first (package.json back byte-exact, BOM and CRLF included),
/// redirects the CRLF lock, and `rollback` restores the upstream lock.
#[tokio::test]
async fn berry_crlf_takeovers_round_trip_both_directions() {
    let server = wiremock::MockServer::start().await;
    let hosted_url = mount_berry_hosted_api(&server).await;
    mount_npm_registry(
        &server,
        "left-pad",
        "1.3.0",
        npm_tgz("left-pad", "1.3.0", ORIG_INDEX),
    )
    .await;
    // The hosted pin is the tarball-URL locator `left-pad@<url>` (#404).
    let encoded = format!("left-pad@{hosted_url}\"");
    let (pkg, lock) = (
        windows_shape(BERRY_WIN_PKG, true),
        windows_shape(&berry_win_lock(), false),
    );
    let assert_crlf = |root: &Path, ctx: &str| {
        for rel in ["package.json", "yarn.lock"] {
            let text = std::fs::read_to_string(root.join(rel)).unwrap();
            assert_eq!(
                text.matches('\n').count(),
                text.matches("\r\n").count(),
                "{ctx}: {rel} keeps CRLF"
            );
        }
    };

    // ── hosted → vendored ──
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    stage_berry_project(root, &pkg, &lock);
    let (code, env) = hosted_scan_cli(root, &server.uri());
    assert_eq!(code, 0, "hosted scan: {env:#}");
    assert_eq!(hosted_pin_count(&env), 1, "{env:#}");
    let hosted_lock = std::fs::read_to_string(root.join("yarn.lock")).unwrap();
    assert!(hosted_lock.contains(&encoded), "{hosted_lock:?}");
    assert_crlf(root, "hosted");
    assert!(
        !root.join(".socket/vendor/redirect-state.json").exists(),
        "hosted mode writes no ledger"
    );

    prebuilt_common::mount_project(&server, root).await;
    // An eject: the hosted pin's record comes from the API.
    let uri = server.uri();
    let (code, env) = vendor_online_cli(
        root,
        &uri,
        &uri,
        &[
            "--api-url",
            &uri,
            "--org",
            "test-org",
            "--api-token",
            "fake",
        ],
    );
    assert_eq!(code, 0, "vendor over the hosted pin: {env:#}");
    assert_eq!(env["summary"]["applied"], 1, "{env:#}");
    let vendored_lock = std::fs::read_to_string(root.join("yarn.lock")).unwrap();
    assert!(
        !vendored_lock.contains("__archiveUrl") && vendored_lock.contains(".socket/vendor/npm/"),
        "fully vendored: {vendored_lock:?}"
    );
    assert_crlf(root, "hosted→vendored");
    let (code, env) = vendor_cli(root, &["--revert"]);
    assert_eq!(code, 0, "revert: {env:#}");
    let reverted = std::fs::read_to_string(root.join("yarn.lock")).unwrap();
    let (normalized, upstream_checksum) = split_berry_checksum(&reverted);
    assert_eq!(
        normalized, lock,
        "revert lands on the upstream registry entry (CRLF kept), not the hosted URL"
    );
    assert_ne!(
        upstream_checksum,
        format!("10c0/{}", "7".repeat(128)),
        "the hosted grant's checksum is gone"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("package.json")).unwrap(),
        pkg
    );

    // ── vendored → hosted ──
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    stage_berry_project(root, &pkg, &lock);
    let (code, env) = vendor_cli(root, &[]);
    assert_eq!(code, 0, "vendor: {env:#}");
    server.reset().await;
    mount_berry_hosted_api(&server).await;
    mount_npm_registry(
        &server,
        "left-pad",
        "1.3.0",
        npm_tgz("left-pad", "1.3.0", ORIG_INDEX),
    )
    .await;
    let (code, env) = hosted_scan_cli(root, &server.uri());
    assert_eq!(code, 0, "hosted scan over the vendored pair: {env:#}");
    assert_eq!(hosted_pin_count(&env), 1, "{env:#}");
    assert!(
        env.to_string()
            .contains("redirect_takeover_reverted_vendored"),
        "the takeover is surfaced: {env:#}"
    );
    // The vendored `resolutions` entry is gone and the hosted pin (#404
    // option C) took its place, in the manifest's own layout: BOM + CRLF.
    let hosted_pkg = std::fs::read_to_string(root.join("package.json")).unwrap();
    assert!(
        hosted_pkg.starts_with('\u{feff}'),
        "BOM kept: {hosted_pkg:?}"
    );
    let pin_line = format!("    \"left-pad@npm:1.3.0\": \"{hosted_url}\"\r\n");
    assert!(
        hosted_pkg.contains(&pin_line) && !hosted_pkg.contains(".socket/vendor/"),
        "the hosted pin replaced the vendored resolutions entry: {hosted_pkg:?}"
    );
    let unpinned = hosted_pkg.replace(&format!(",\r\n  \"resolutions\": {{\r\n{pin_line}  }}"), "");
    assert_eq!(unpinned, pkg, "nothing else in package.json changed");
    let hosted_lock = std::fs::read_to_string(root.join("yarn.lock")).unwrap();
    assert!(
        hosted_lock.contains(&encoded) && !hosted_lock.contains(".socket/vendor/"),
        "fully hosted: {hosted_lock:?}"
    );
    assert_crlf(root, "vendored→hosted");
    let env_pairs = online_env(&server.uri(), &server.uri());
    let env_pairs: Vec<(&str, &str)> = env_pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (code, stdout, stderr) = run_cli(
        root,
        &[
            "rollback",
            "--json",
            "--yes",
            "--cwd",
            root.to_str().unwrap(),
        ],
        &env_pairs,
    );
    assert_eq!(code, 0, "rollback: {stdout}\n{stderr}");
    let rolled_back = std::fs::read_to_string(root.join("yarn.lock")).unwrap();
    let (normalized, checksum) = split_berry_checksum(&rolled_back);
    assert_eq!(normalized, lock, "rollback restores the upstream CRLF lock");
    assert_eq!(
        checksum, upstream_checksum,
        "both unwinds re-derive the same upstream checksum"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("package.json")).unwrap(),
        pkg
    );
}

/// `scan --mode hosted --json --yes <extra...>` through the binary.
fn hosted_scan_cli_with(root: &Path, api_url: &str, extra: &[&str]) -> (i32, Value) {
    let mut args = vec![
        "scan",
        "--mode",
        "hosted",
        "--json",
        "--yes",
        "--cwd",
        root.to_str().unwrap(),
        "--api-url",
        api_url,
        "--org",
        "test-org",
        "--api-token",
        "fake-token",
    ];
    args.extend_from_slice(extra);
    let (code, stdout, stderr) = run_cli(root, &args, &[]);
    let env: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "scan --mode hosted --json must emit JSON: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
    });
    (code, env)
}

/// The mode wiring a takeover would touch: the berry pair, `.yarnrc.yml`,
/// and everything under `.socket/vendor/` (vendor ledger, artifact, marker,
/// redirect ledger), as `(relative path, bytes)`.
fn berry_wiring_snapshot(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    for rel in ["package.json", "yarn.lock", ".yarnrc.yml"] {
        out.insert(rel.to_string(), std::fs::read(root.join(rel)).unwrap());
    }
    walk(root, &root.join(".socket/vendor"), &mut out);
    out
}

/// Mode takeovers must refuse a berry project the NEW mode would refuse
/// BEFORE reverting the OLD mode's wiring. The reverts keep line endings as
/// they are (a mixed lock stays mixed), while the forward hosted rewriter
/// and vendored backend refuse a mixed file (and an unsupported
/// `.yarnrc.yml` compressionLevel) — so reverting first left the package
/// unpatched in BOTH modes: `scan --mode hosted` reported
/// `redirect_takeover_reverted_vendored` ("now fully hosted") then
/// `redirected: 0`; `vendor` reported `vendor_takeover_reverted_redirect`
/// then failed. Each leg (wet and --dry-run) asserts the old mode's wiring
/// stays byte-identical, the refusal carries the new mode's code, and no
/// takeover is announced.
#[tokio::test]
async fn berry_takeovers_refuse_before_reverting_the_old_mode() {
    let server = wiremock::MockServer::start().await;
    mount_berry_hosted_api(&server).await;
    let (pkg, lock) = (
        windows_shape(BERRY_WIN_PKG, true),
        windows_shape(&berry_win_lock(), false),
    );
    // Each breakage lands AFTER the old mode is wired. `mix`: an editor
    // saves one header line of `rel` with LF. `compression`: the project
    // opts into a compressionLevel neither mode can reproduce.
    type Break = fn(&Path, &str);
    let mix: Break = |root, rel| {
        let text = std::fs::read_to_string(root.join(rel)).unwrap();
        std::fs::write(root.join(rel), text.replacen("\r\n", "\n", 1)).unwrap();
    };
    let compression: Break = |root, _| {
        std::fs::write(
            root.join(".yarnrc.yml"),
            "nodeLinker: node-modules\r\nenableGlobalCache: false\r\ncompressionLevel: 9\r\n",
        )
        .unwrap();
    };
    // #539 (Bugbot on #978): the project switches to Plug'n'Play, explicitly
    // or by dropping `nodeLinker` (berry's default), before `yarn install`
    // writes a loader — a lock-only PnP project vendored mode refuses.
    let pnp_linker: Break = |root, _| {
        std::fs::write(
            root.join(".yarnrc.yml"),
            "nodeLinker: pnp\r\nenableGlobalCache: false\r\n",
        )
        .unwrap();
    };
    let default_linker: Break = |root, _| {
        std::fs::write(root.join(".yarnrc.yml"), "enableGlobalCache: false\r\n").unwrap();
    };

    // ── vendored → hosted ──
    for (label, breakage, rel, code) in [
        (
            "mixed lock",
            mix,
            "yarn.lock",
            "redirect_yarn_berry_mixed_line_endings",
        ),
        // #628: hosted mode re-renders the root manifest (its
        // `resolutions`), so a mixed one is refused before the revert, the
        // same decision the hosted→vendored leg below takes.
        (
            "mixed package.json",
            mix,
            "package.json",
            "redirect_yarn_berry_mixed_line_endings",
        ),
        (
            "compressionLevel",
            compression,
            "",
            "redirect_yarn_berry_cache_unsupported",
        ),
    ] {
        for dry in [true, false] {
            let ctx = format!("vendored→hosted {label} dry={dry}");
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            stage_berry_project(root, &pkg, &lock);
            let (exit, env) = vendor_cli(root, &[]);
            assert_eq!(exit, 0, "{ctx}: vendor: {env:#}");
            breakage(root, rel);
            let before = berry_wiring_snapshot(root);
            let extra: &[&str] = if dry { &["--dry-run"] } else { &[] };
            let (_, env) = hosted_scan_cli_with(root, &server.uri(), extra);
            let text = env.to_string();
            assert!(text.contains(code), "{ctx}: refused with {code}: {env:#}");
            for announced in [
                "redirect_takeover_reverted_vendored",
                "redirect_would_revert_vendored",
            ] {
                assert!(
                    !text.contains(announced),
                    "{ctx}: no takeover ({announced}): {env:#}"
                );
            }
            assert_eq!(hosted_pin_count(&env), 0, "{ctx}: {env:#}");
            let skipped = hosted_skips(&env);
            assert!(
                skipped
                    .iter()
                    .any(|s| s["purl"] == PURL && s["reason"] == code),
                "{ctx}: the purl is skipped with the refusal's code: {env:#}"
            );
            assert_eq!(
                berry_wiring_snapshot(root),
                before,
                "{ctx}: the vendored wiring, ledger and artifact stay byte-identical"
            );
        }
    }

    // ── hosted → vendored ──
    for (label, breakage, rel, code) in [
        (
            "mixed lock",
            mix,
            "yarn.lock",
            "vendor_yarn_berry_mixed_line_endings",
        ),
        (
            "mixed package.json",
            mix,
            "package.json",
            "vendor_yarn_berry_mixed_line_endings",
        ),
        (
            "compressionLevel",
            compression,
            "",
            "vendor_yarn_berry_cache_unsupported",
        ),
        (
            "pnp linker",
            pnp_linker,
            "",
            "vendor_yarn_berry_unsupported",
        ),
        (
            "default pnp linker",
            default_linker,
            "",
            "vendor_yarn_berry_unsupported",
        ),
    ] {
        for dry in [true, false] {
            let ctx = format!("hosted→vendored {label} dry={dry}");
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            stage_berry_project(root, &pkg, &lock);
            let (exit, env) = hosted_scan_cli_with(root, &server.uri(), &[]);
            assert_eq!(exit, 0, "{ctx}: hosted scan: {env:#}");
            assert_eq!(hosted_pin_count(&env), 1, "{ctx}: {env:#}");
            breakage(root, rel);
            let before = berry_wiring_snapshot(root);
            let extra: &[&str] = if dry { &["--dry-run"] } else { &[] };
            let (exit, env) = vendor_cli(root, extra);
            assert_eq!(exit, 1, "{ctx}: the refusal fails the run: {env:#}");
            let failed = find_event(&env, "failed", Some(code));
            assert_eq!(failed["purl"], PURL, "{ctx}: {failed}");
            let text = env.to_string();
            for announced in [
                "vendor_takeover_reverted_redirect",
                "vendor_would_revert_redirect",
            ] {
                assert!(
                    !text.contains(announced),
                    "{ctx}: no takeover ({announced}): {env:#}"
                );
            }
            assert_eq!(
                berry_wiring_snapshot(root),
                before,
                "{ctx}: the hosted lock edits stay byte-identical"
            );
        }
    }
}

/// #364: an offline mirror (`yarn-offline-mirror` in `.yarnrc` or
/// `.npmrc`) refuses the yarn classic hosted rewrite, while vendored mode
/// works with one. A vendored→hosted takeover must therefore keep the
/// package vendored: reverting first would leave it patched in neither mode.
#[tokio::test]
async fn classic_vendored_to_hosted_takeover_refuses_with_offline_mirror() {
    let server = wiremock::MockServer::start().await;
    mount_berry_hosted_api(&server).await;
    let code = "redirect_yarn_classic_offline_mirror";
    let pkg = r#"{"name":"classic-mirror","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}"#;
    let lock = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\
                # yarn lockfile v1\n\n\n\
                left-pad@1.3.0:\n  version \"1.3.0\"\n  \
                resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#aaaa\"\n  \
                integrity sha512-UPSTREAMupstream==\n";
    for (rc, text) in [
        (".yarnrc", "yarn-offline-mirror \"./mirror\"\n"),
        (".npmrc", "yarn-offline-mirror=./mirror\n"),
    ] {
        for dry in [true, false] {
            let ctx = format!("{rc} dry={dry}");
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            stage_berry_project(root, pkg, lock);
            std::fs::remove_file(root.join(".yarnrc.yml")).unwrap();
            let (exit, env) = vendor_cli(root, &[]);
            assert_eq!(exit, 0, "{ctx}: vendor: {env:#}");
            std::fs::write(root.join(rc), text).unwrap();
            let snapshot = || {
                ["package.json", "yarn.lock", ".socket/vendor/state.json"]
                    .map(|rel| std::fs::read(root.join(rel)).ok())
            };
            let before = snapshot();
            let extra: &[&str] = if dry { &["--dry-run"] } else { &[] };
            let (_, env) = hosted_scan_cli_with(root, &server.uri(), extra);
            let text = env.to_string();
            assert!(text.contains(code), "{ctx}: refused with {code}: {env:#}");
            for announced in [
                "redirect_takeover_reverted_vendored",
                "redirect_would_revert_vendored",
            ] {
                assert!(
                    !text.contains(announced),
                    "{ctx}: no takeover ({announced}): {env:#}"
                );
            }
            assert_eq!(hosted_pin_count(&env), 0, "{ctx}: {env:#}");
            assert_eq!(
                snapshot(),
                before,
                "{ctx}: the vendored wiring and ledger stay byte-identical"
            );
            assert!(
                String::from_utf8(before[1].clone().unwrap())
                    .unwrap()
                    .contains(".socket/vendor/npm/"),
                "{ctx}: the lock was vendored"
            );
        }
    }
}

/// #468: a vendored→hosted takeover whose grant has no `yarnBerry10c0`
/// cache checksum (vendored mode never needs it) must keep the package
/// vendored. The berry rewriter skips such a dep with
/// `redirect_yarn_berry_missing_checksum`; reverting the vendored wiring
/// first left it patched in neither mode while the run exited 0 announcing
/// "now fully hosted".
#[tokio::test]
async fn berry_vendored_to_hosted_takeover_keeps_vendored_without_berry_checksum() {
    let server = wiremock::MockServer::start().await;
    mount_berry_hosted_api_opts(&server, false).await;
    let code = "redirect_yarn_berry_missing_checksum";
    for dry in [true, false] {
        let ctx = format!("dry={dry}");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        stage_berry_project(root, BERRY_WIN_PKG, &berry_win_lock());
        let (exit, env) = vendor_cli(root, &[]);
        assert_eq!(exit, 0, "{ctx}: vendor: {env:#}");
        let before = berry_wiring_snapshot(root);
        let extra: &[&str] = if dry { &["--dry-run"] } else { &[] };
        let (_, env) = hosted_scan_cli_with(root, &server.uri(), extra);
        let text = env.to_string();
        assert!(text.contains(code), "{ctx}: refused with {code}: {env:#}");
        for announced in [
            "redirect_takeover_reverted_vendored",
            "redirect_would_revert_vendored",
        ] {
            assert!(
                !text.contains(announced),
                "{ctx}: no takeover ({announced}): {env:#}"
            );
        }
        assert_eq!(hosted_pin_count(&env), 0, "{ctx}: {env:#}");
        let skipped = hosted_skips(&env);
        assert!(
            skipped
                .iter()
                .any(|s| s["purl"] == PURL && s["reason"] == code),
            "{ctx}: the purl is skipped with the gate's code: {env:#}"
        );
        assert_eq!(
            berry_wiring_snapshot(root),
            before,
            "{ctx}: the vendored wiring, ledger and artifact stay byte-identical"
        );
    }
}

/// #369: a hosted→vendored takeover must run the berry backend's
/// per-package gates (another locked version of the name, a user-authored
/// `resolutions` override) BEFORE restoring the upstream registry entry.
/// Restoring first left the package patched in neither mode: the hosted
/// redirect was gone and vendoring then refused with
/// `vendor_override_conflict`.
#[tokio::test]
async fn berry_hosted_to_vendored_takeover_runs_package_gates_first() {
    let server = wiremock::MockServer::start().await;
    mount_berry_hosted_api(&server).await;
    // The upstream entry the takeover's restore reads: the gates are
    // evaluated on the restored files, so the restore itself must succeed.
    mount_npm_registry(
        &server,
        "left-pad",
        "1.3.0",
        npm_tgz("left-pad", "1.3.0", ORIG_INDEX),
    )
    .await;
    type Break = fn(&Path);
    // A workspace member's lock entry for another version of the name: a
    // name-keyed `resolutions` entry would move it too.
    let other_version: Break = |root| {
        let lock = std::fs::read_to_string(root.join("yarn.lock")).unwrap();
        let extra = format!(
            "\n\"left-pad@npm:1.1.3\":\n  version: 1.1.3\n  \
             resolution: \"left-pad@npm:1.1.3\"\n  checksum: 10c0/{}\n  \
             languageName: node\n  linkType: hard\n",
            "5".repeat(128)
        );
        std::fs::write(root.join("yarn.lock"), lock + &extra).unwrap();
    };
    // A user-authored range override for the name, merged into any
    // `resolutions` table the hosted wiring already wrote.
    let user_resolution: Break = |root| {
        let pkg = std::fs::read_to_string(root.join("package.json")).unwrap();
        let mut pkg: Value = serde_json::from_str(&pkg).unwrap();
        let table = pkg
            .as_object_mut()
            .unwrap()
            .entry("resolutions")
            .or_insert_with(|| json!({}));
        table
            .as_object_mut()
            .unwrap()
            .insert("left-pad".into(), json!("^1.0.0"));
        let text = serde_json::to_string_pretty(&pkg).unwrap() + "\n";
        std::fs::write(root.join("package.json"), text).unwrap();
    };
    for (label, breakage) in [
        ("other locked version", other_version),
        ("user resolutions", user_resolution),
    ] {
        for dry in [true, false] {
            let ctx = format!("{label} dry={dry}");
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            stage_berry_project(root, BERRY_WIN_PKG, &berry_win_lock());
            let (exit, env) = hosted_scan_cli_with(root, &server.uri(), &[]);
            assert_eq!(exit, 0, "{ctx}: hosted scan: {env:#}");
            assert_eq!(hosted_pin_count(&env), 1, "{ctx}: {env:#}");
            breakage(root);
            let before = berry_wiring_snapshot(root);
            // The hosted pin's origin must count as the patch server, or
            // the vendor run never sees it as a takeover.
            let uri = server.uri();
            // An eject: the hosted pin's record comes from the API.
            let mut args = vec![
                "vendor",
                "--json",
                "--cwd",
                root.to_str().unwrap(),
                "--patch-server-url",
                &uri,
                "--api-url",
                &uri,
                "--org",
                "test-org",
                "--api-token",
                "fake",
            ];
            if dry {
                args.push("--dry-run");
            }
            let env = online_env(&uri, &uri);
            let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let (exit, stdout, stderr) = run_cli(root, &args, &env);
            let text = format!("{stdout}\n{stderr}");
            assert_ne!(exit, 0, "{ctx}: the refusal fails the run: {text}");
            assert!(
                text.contains("vendor_override_conflict"),
                "{ctx}: refused with the gate's code: {text}"
            );
            for announced in [
                "vendor_takeover_reverted_redirect",
                "vendor_would_revert_redirect",
            ] {
                assert!(
                    !text.contains(announced),
                    "{ctx}: no takeover ({announced}): {text}"
                );
            }
            assert_eq!(
                berry_wiring_snapshot(root),
                before,
                "{ctx}: the hosted lock edits stay byte-identical"
            );
        }
    }
}

/// A takeover refusal names the lock entry it stops on, and berry keys a
/// dependency from a git remote by its URL, userinfo included. The
/// vendored backend's own refusal (no hosted pin) shows that URL
/// redacted; the one raised before the takeover's restore must too.
///
/// The second password holds a `|`. Yarn 4.12.0 locks it as it is written,
/// and a URL quoted in prose is taken to end at one: neither caller may
/// show it.
#[tokio::test]
async fn berry_takeover_refusal_shows_no_credential_of_a_lock_key() {
    const TOKEN: &str = "s3cr3tT0kenValue123";
    let server = wiremock::MockServer::start().await;
    mount_berry_hosted_api(&server).await;
    mount_npm_registry(
        &server,
        "left-pad",
        "1.3.0",
        npm_tgz("left-pad", "1.3.0", ORIG_INDEX),
    )
    .await;
    let uri = server.uri();
    for password in [TOKEN.to_string(), format!("pa|{TOKEN}")] {
        // The entry Yarn 4.12.0 writes for a workspace member that declares
        // `"left-pad": "git+http://ci-user:<password>@<host>/left-pad.git#v1.3.1"`.
        let remote = format!("git+http://ci-user:{password}@git.corp.example/left-pad.git");
        let git_entry = format!(
            "\n\"left-pad@{remote}#v1.3.1\":\n  version: 1.3.1\n  \
             resolution: \"left-pad@{remote}#commit=d6d58dcd7e43ea56d7b5d038b6c51ed361bbc147\"\n  \
             checksum: 10c0/{}\n  languageName: node\n  linkType: hard\n",
            "5".repeat(128)
        );
        for hosted in [false, true] {
            for output in [&[][..], &["--json"], &["--silent"]] {
                let ctx = format!("password={password} hosted={hosted} {output:?}");
                let tmp = tempfile::tempdir().unwrap();
                let root = tmp.path();
                stage_berry_project(root, BERRY_WIN_PKG, &berry_win_lock());
                if hosted {
                    let (exit, env) = hosted_scan_cli_with(root, &uri, &[]);
                    assert_eq!(exit, 0, "{ctx}: hosted scan: {env:#}");
                    assert_eq!(hosted_pin_count(&env), 1, "{ctx}: {env:#}");
                }
                let lock = std::fs::read_to_string(root.join("yarn.lock")).unwrap();
                std::fs::write(root.join("yarn.lock"), lock + &git_entry).unwrap();
                let before = berry_wiring_snapshot(root);
                let mut args = vec![
                    "scan",
                    "--mode",
                    "vendored",
                    "--yes",
                    "--cwd",
                    root.to_str().unwrap(),
                    "--api-url",
                    &uri,
                    "--org",
                    "test-org",
                    "--api-token",
                    "fake-token",
                ];
                args.extend_from_slice(output);
                let env = online_env(&uri, &uri);
                let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
                let (exit, stdout, stderr) = run_cli(root, &args, &env);
                let text = format!("{stdout}\n{stderr}");
                assert_eq!(exit, 1, "{ctx}: the refusal fails the run: {text}");
                assert!(
                    text.contains("resolves left-pad through a protocol vendor cannot own"),
                    "{ctx}: refused on the git entry: {text}"
                );
                assert!(
                    !text.contains(TOKEN),
                    "{ctx}: the refusal shows the credential of the entry's URL: {text}"
                );
                assert!(
                    text.contains("git+http://<redacted>@git.corp.example/left-pad.git#v1.3.1"),
                    "{ctx}: the entry is still named: {text}"
                );
                assert_eq!(
                    berry_wiring_snapshot(root),
                    before,
                    "{ctx}: nothing is rewired"
                );
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// 9. offline with no local source
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn offline_missing_artifact_fails() {
    let fx = npm_fixture();
    let (code, env) = vendor_cli(fx.root(), &["--offline"]);
    assert_eq!(code, 1, "{env:#}");
    assert_eq!(env["status"], "partialFailure");
    find_event(&env, "failed", Some("vendor_service_offline_conflict"));
    assert!(!fx.vendor_dir().exists());
    assert_eq!(fx.lock_bytes(), fx.original_lock);
}

// ─────────────────────────────────────────────────────────────────────
// 10a. apply after vendor — npm yields with skipped/vendored
// ─────────────────────────────────────────────────────────────────────

/// Apply yields to vendor for EVERY ecosystem (CLI_CONTRACT.md): a purl
/// recorded in `.socket/vendor/state.json` is skipped with reason
/// `vendored` — the committed artifact + lock wiring are the patch, so an
/// in-place re-patch of node_modules is redundant at best and fights the
/// vendor lifecycle at worst. Installed tree, lock, and artifact must all
/// be byte-untouched.
#[tokio::test]
async fn vendored_npm_purl_skipped_by_apply() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let lock_after_vendor = fx.lock_bytes();
    let tgz_after_vendor = std::fs::read(fx.tgz_path()).unwrap();
    assert_eq!(std::fs::read(fx.installed_index()).unwrap(), ORIG_INDEX);

    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &[
            "apply",
            "--json",
            "--offline",
            "--cwd",
            fx.root().to_str().unwrap(),
        ],
        &[],
    );
    let env: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("apply --json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    assert_eq!(code, 0, "apply after vendor exits 0: {env:#}");
    assert_eq!(env["status"], "success");
    let skipped = find_event(&env, "skipped", Some("vendored"));
    assert_eq!(skipped["purl"], PURL);
    assert_eq!(env["summary"]["applied"], 0);

    assert_eq!(
        std::fs::read(fx.installed_index()).unwrap(),
        ORIG_INDEX,
        "apply must not re-patch a vendor-owned installed tree"
    );
    assert_eq!(
        fx.lock_bytes(),
        lock_after_vendor,
        "apply must not disturb the vendored lock wiring"
    );
    assert_eq!(
        std::fs::read(fx.tgz_path()).unwrap(),
        tgz_after_vendor,
        "apply must not touch the vendored artifact"
    );
}

/// The wiped-tree variant: with node_modules gone entirely, a vendored
/// purl must STILL surface as `skipped`/`vendored` (exit 0) — never as
/// `package_not_installed` — because the committed artifact is the source
/// of truth, not the installed tree.
#[tokio::test]
async fn vendored_npm_purl_skipped_even_without_installed_tree() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    std::fs::remove_dir_all(fx.root().join("node_modules")).unwrap();

    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &[
            "apply",
            "--json",
            "--offline",
            "--cwd",
            fx.root().to_str().unwrap(),
        ],
        &[],
    );
    let env: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("apply --json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    assert_eq!(
        code, 0,
        "vendored purl with no installed tree must exit 0: {env:#}"
    );
    assert_eq!(env["status"], "success");
    let skipped = find_event(&env, "skipped", Some("vendored"));
    assert_eq!(skipped["purl"], PURL);
    assert!(
        !events(&env)
            .iter()
            .any(|e| e["errorCode"] == "package_not_installed"),
        "vendored must win over package_not_installed: {env:#}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// 10a′. rollback after vendor — vendoring is reverted
// ─────────────────────────────────────────────────────────────────────

/// `rollback` reverts vendor-owned purls (lock restored byte-for-byte,
/// artifact + ledger entry gone, manifest entry removed), surfaced as a
/// `rolledBack` event with `details.mode: "vendored"`; both the unscoped and identifier-scoped spellings
/// act.
#[tokio::test]
async fn vendored_purl_excluded_from_rollback() {
    // The fixture is re-vendored between the unscoped and the
    // identifier-scoped runs.
    let fx = npm_fixture();
    // The default rollback now removes the manifest entry AND sweeps the
    // now-unused blobs, and re-vendoring needs both back — snapshot the
    // seeded manifest + blob store and restore them between iterations.
    let seeded_manifest = std::fs::read(fx.manifest_path()).expect("seeded manifest");
    let blobs_dir = fx.root().join(".socket").join("blobs");
    let seeded_blobs: Vec<(std::ffi::OsString, Vec<u8>)> = std::fs::read_dir(&blobs_dir)
        .expect("seeded blobs dir")
        .map(|e| {
            let e = e.expect("dir entry");
            (e.file_name(), std::fs::read(e.path()).expect("blob bytes"))
        })
        .collect();
    for extra in [&[][..], &[PURL][..]] {
        std::fs::write(fx.manifest_path(), &seeded_manifest).expect("re-seed manifest");
        std::fs::create_dir_all(&blobs_dir).expect("blobs dir");
        for (name, bytes) in &seeded_blobs {
            std::fs::write(blobs_dir.join(name), bytes).expect("re-seed blob");
        }
        assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
        let mut argv = vec![
            "rollback",
            "--json",
            "--offline",
            "--cwd",
            fx.root().to_str().unwrap(),
        ];
        argv.extend_from_slice(extra);
        let (code, stdout, stderr) = run_cli(fx.root(), &argv, &[]);
        let out: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("rollback --json must emit JSON: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
        });
        assert_eq!(code, 0, "vendored rollback exits 0: {out:#}");
        assert_eq!(out["status"], "success", "{out:#}");
        assert_eq!(
            rollback_json::skipped_with(&out, "vendored"),
            json!([]),
            "no benign skip remains — the vendored leg acted: {out:#}"
        );
        assert_eq!(
            rollback_json::vendored_reverted(&out),
            json!([PURL]),
            "the revert must be surfaced: {out:#}"
        );
        assert_eq!(out["summary"]["failed"], 0, "{out:#}");
        assert_eq!(
            rollback_json::manifest_removed(&out),
            json!([PURL]),
            "the manifest entry leaves with the vendored state: {out:#}"
        );

        assert_eq!(
            std::fs::read(fx.installed_index()).unwrap(),
            ORIG_INDEX,
            "rollback must not touch the installed tree of a vendored purl"
        );
        assert_eq!(
            fx.lock_bytes(),
            fx.original_lock,
            "the lock must be restored byte-for-byte"
        );
        assert!(!fx.tgz_path().is_file(), "artifact deleted");
        assert!(!fx.state_path().is_file(), "emptied ledger deleted");
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(fx.manifest_path()).unwrap()).unwrap();
        assert_eq!(manifest["patches"], json!({}), "manifest entry removed");
    }
}

// ─────────────────────────────────────────────────────────────────────
// 10a″. remove after vendor — vendoring is reverted
// ─────────────────────────────────────────────────────────────────────

/// `remove` on a vendored purl reverts the vendoring (lock restored
/// byte-for-byte, artifact + ledger entry gone) in addition to deleting
/// the manifest entry — one command, patch fully gone. The reverted purl
/// rides the envelope as `removed`/`vendor_reverted` WITHOUT bumping
/// `summary.removed` (that count stays "manifest entries deleted").
#[tokio::test]
async fn remove_reverts_vendoring() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);

    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &[
            "remove",
            PURL,
            "--json",
            "--offline",
            "--yes",
            "--cwd",
            fx.root().to_str().unwrap(),
        ],
        &[],
    );
    let env: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("remove --json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    assert_eq!(code, 0, "remove of a vendored purl exits 0: {env:#}");
    assert_eq!(env["status"], "success");
    let reverted = find_event(&env, "removed", Some("vendor_reverted"));
    assert_eq!(reverted["purl"], PURL);
    assert_eq!(reverted["details"]["mode"], "vendored", "{env:#}");
    assert_eq!(
        env["summary"]["removed"], 1,
        "summary.removed counts manifest entries only: {env:#}"
    );

    assert_eq!(
        fx.lock_bytes(),
        fx.original_lock,
        "remove must restore the pre-vendor lock byte-for-byte"
    );
    assert!(!fx.vendor_dir().exists(), "vendor tree fully removed");
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(fx.manifest_path()).unwrap()).unwrap();
    assert!(
        manifest["patches"].as_object().unwrap().is_empty(),
        "manifest entry removed: {manifest:#}"
    );
}

/// `--skip-rollback` promises "don't touch my tree": the vendor wiring and
/// artifact stay in place (surfaced as `skipped`/`vendor_state_retained`),
/// only the manifest entry goes. The next plain `vendor` run then
/// reconcile-reverts the dropped entry.
#[tokio::test]
async fn remove_skip_rollback_retains_vendoring() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let wired_lock = fx.lock_bytes();

    let (code, stdout, _stderr) = run_cli(
        fx.root(),
        &[
            "remove",
            PURL,
            "--json",
            "--offline",
            "--yes",
            "--skip-rollback",
            "--cwd",
            fx.root().to_str().unwrap(),
        ],
        &[],
    );
    let env: Value = serde_json::from_str(&stdout).expect("envelope");
    assert_eq!(code, 0, "{env:#}");
    let retained = find_event(&env, "skipped", Some("vendor_state_retained"));
    assert_eq!(retained["purl"], PURL);
    assert!(
        !events(&env)
            .iter()
            .any(|e| e["errorCode"] == "vendor_reverted"),
        "--skip-rollback must not revert: {env:#}"
    );

    assert_eq!(fx.lock_bytes(), wired_lock, "wiring untouched");
    assert!(fx.tgz_path().is_file(), "artifact untouched");
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert!(state["entries"][PURL].is_object(), "ledger entry retained");

    // The dropped-from-manifest entry is now reconcile-reverted by the
    // next plain vendor run (completing the two-step lifecycle).
    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "{env:#}");
    find_event(&env, "removed", Some("vendor_reconciled"));
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock restored");
}

/// A detached vendored patch has no manifest entry; `remove <purl>` must
/// still find it in the ledger, revert it, and exit 0 — not `not_found`.
/// Here the revert IS the removal, so it bumps `summary.removed`.
#[tokio::test]
async fn remove_detached_only_purl_reverts() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);

    // Detach the entry and drop the manifest record (the state a
    // `scan --mode vendored` run leaves behind).
    let mut state: Value =
        serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    state["entries"][PURL]["detached"] = json!(true);
    std::fs::write(fx.state_path(), serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    std::fs::write(fx.manifest_path(), b"{\"patches\": {}}\n").unwrap();

    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &[
            "remove",
            PURL,
            "--json",
            "--offline",
            "--yes",
            "--cwd",
            fx.root().to_str().unwrap(),
        ],
        &[],
    );
    let env: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("remove --json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    assert_eq!(code, 0, "detached purl must be removable: {env:#}");
    assert_eq!(env["status"], "success");
    let reverted = find_event(&env, "removed", Some("vendor_reverted"));
    assert_eq!(reverted["purl"], PURL);
    assert_eq!(reverted["details"]["mode"], "vendored", "{env:#}");
    assert_eq!(env["summary"]["removed"], 1, "{env:#}");

    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock restored");
    assert!(!fx.vendor_dir().exists(), "vendor tree removed");
}

// ─────────────────────────────────────────────────────────────────────
// 10b. apply after vendor — golang yields with skipped/vendored
// ─────────────────────────────────────────────────────────────────────

/// The golang half of "apply yields to vendor" (CLI_CONTRACT.md): a module
/// recorded in `.socket/vendor/state.json` must be skipped by `apply` with
/// reason `vendored` — apply must never repoint the vendor-owned `replace`
/// back at `.socket/go-patches/`. The ledger entry is seeded by hand (the
/// exact state `vendor` persists) so the test needs no full go vendor run.
#[tokio::test]
async fn vendored_golang_purl_skipped_by_apply() {
    use socket_patch_core::vendor::state::{VendorArtifact, VendorEntry, VendorState};

    const MODULE: &str = "github.com/foo/bar";
    const VERSION: &str = "v1.4.2";
    let purl = format!("pkg:golang/{MODULE}@{VERSION}");
    const PRISTINE: &[u8] = b"package bar\n\nfunc Hello() string { return \"hi\" }\n";
    const GO_PATCHED: &[u8] = b"package bar\n\nfunc Hello() string { return \"PATCHED\" }\n";

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // Fake extracted module cache (the crawler's discovery source).
    let cache_dir = root.join("modcache").join(format!("{MODULE}@{VERSION}"));
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::write(cache_dir.join("bar.go"), PRISTINE).unwrap();
    std::fs::write(
        cache_dir.join("go.mod"),
        "module github.com/foo/bar\n\ngo 1.21\n",
    )
    .unwrap();

    // Consumer go.mod carrying the vendor-owned replace, exactly as the
    // vendor backend wires it.
    let replace_target = format!("./.socket/vendor/golang/{UUID}/{MODULE}@{VERSION}");
    let gomod = format!(
        "module example.com/app\n\ngo 1.21\n\nrequire {MODULE} {VERSION}\n\n\
         replace {MODULE} {VERSION} => {replace_target}\n"
    );
    std::fs::write(root.join("go.mod"), &gomod).unwrap();

    // Manifest + offline blob for the golang patch.
    let before_hash = compute_git_sha256_from_bytes(PRISTINE);
    let after_hash = compute_git_sha256_from_bytes(GO_PATCHED);
    let socket = root.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let manifest = json!({
        "patches": {
            purl.clone(): {
                "uuid": UUID,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": { "bar.go": { "beforeHash": before_hash, "afterHash": after_hash } },
                "vulnerabilities": {},
                "description": "synthetic", "license": "MIT", "tier": "free"
            }
        }
    });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(&after_hash), GO_PATCHED).unwrap();

    // Seed the ledger with the golang entry (what a `vendor` run records).
    let mut state = VendorState::new();
    state.entries.insert(
        purl.clone(),
        VendorEntry::new(
            "golang".to_string(),
            purl.clone(),
            UUID.to_string(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: format!(".socket/vendor/golang/{UUID}/{MODULE}@{VERSION}"),
                sha256: String::new(),
                size: None,
                platform_locked: None,
                file_inventory: None,
            },
            Vec::new(),
        ),
    );
    socket_patch_core::vendor::save_state(root, &state)
        .await
        .expect("seed state.json");

    // apply (through the binary: scrubbed env + child-only GOMODCACHE).
    let (code, stdout, stderr) = run_cli(
        root,
        &[
            "apply",
            "--json",
            "--offline",
            "--ecosystems",
            "golang",
            "--cwd",
            root.to_str().unwrap(),
        ],
        &[("GOMODCACHE", root.join("modcache").to_str().unwrap())],
    );
    let env: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("apply --json envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    assert_eq!(code, 0, "apply must succeed while yielding: {env:#}");
    assert_eq!(env["status"], "success");
    let skipped = find_event(&env, "skipped", Some("vendored"));
    assert_eq!(skipped["purl"], purl);

    // Apply must not have re-pointed the replace or materialised a
    // go-patches redirect.
    assert_eq!(
        std::fs::read_to_string(root.join("go.mod")).unwrap(),
        gomod,
        "go.mod must be byte-unchanged (the vendor-owned replace stays)"
    );
    assert!(
        !root.join(".socket/go-patches").exists(),
        "apply must not materialise a go-patches redirect for a vendored module"
    );
}

// ─────────────────────────────────────────────────────────────────────
// 11. lock contention
// ─────────────────────────────────────────────────────────────────────

#[test]
fn lock_contention_exits_lock_held() {
    let fx = npm_fixture();
    // Hold the same advisory lock `vendor` takes (`<.socket>/apply.lock`);
    // vendor shares it with apply/rollback so an apply↔vendor race is
    // impossible. flock contention is cross-process, so the child binary
    // genuinely contends with this test's guard.
    let _guard = socket_patch_core::patch::apply_lock::acquire(
        &fx.root().join(".socket"),
        std::time::Duration::ZERO,
    )
    .expect("test holds the lock first");

    let (code, env) = vendor_cli(fx.root(), &["--lock-timeout", "1"]);
    assert_eq!(code, 1, "contended vendor must exit 1: {env:#}");
    assert_eq!(
        env["command"], "vendor",
        "the failure envelope is vendor's own"
    );
    assert_eq!(env["status"], "error");
    assert_eq!(env["error"]["code"], "lock_held");
    assert!(
        events(&env).is_empty(),
        "a pre-event failure carries no events: {env:#}"
    );

    // Nothing happened while contended.
    assert!(
        !fx.vendor_dir().exists(),
        "no vendor writes under contention"
    );
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock untouched");
}

/// `vendor --revert` is documented to work without a manifest, and "a
/// missing ledger is an empty ledger (clean no-op plus the orphan-dir
/// sweep)" (CLI_CONTRACT, "Ownership, state, and reversal"). A project
/// with no `.socket/` directory at all is exactly that case. The apply
/// lock lives INSIDE `.socket/`: `apply_lock::acquire` would create the
/// directory for its lock file (and the guard's drop prune it again), but
/// a no-op revert must never be the thing that creates `.socket/`, even
/// transiently — so `vendor` skips the lock when there is no `.socket/`
/// to serialize against.
#[test]
fn revert_without_a_socket_dir_is_a_clean_no_op() {
    let tmp = tempfile::tempdir().expect("tempdir");
    assert!(!tmp.path().join(".socket").exists());

    let (code, env) = vendor_cli(tmp.path(), &["--revert"]);
    assert_eq!(
        code, 0,
        "an absent ledger is an empty ledger — revert must be a clean no-op: {env:#}"
    );
    assert_ne!(
        env["error"]["code"], "lock_io",
        "revert must not fail on the lock file it would have created inside the \
         missing .socket/ dir: {env:#}"
    );
    assert!(
        !tmp.path().join(".socket").exists(),
        "a no-op revert must not litter a .socket/ dir"
    );
}

// ─────────────────────────────────────────────────────────────────────
// 12. JSON envelope shape
// ─────────────────────────────────────────────────────────────────────

#[test]
fn json_envelope_shape() {
    // Wet run.
    let fx = npm_fixture();
    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(env["command"], "vendor");
    assert_eq!(env["status"], "success");
    assert_eq!(env["dryRun"], false, "dryRun mirrors the (absent) flag");
    let applied = find_event(&env, "applied", None);
    assert_eq!(applied["purl"], PURL);
    assert_eq!(
        applied["files"][0]["path"], "package/index.js",
        "applied event enumerates the patched files"
    );
    // The pre-aggregated summary carries every counter field.
    let summary = env["summary"].as_object().expect("summary object");
    for field in [
        "discovered",
        "downloaded",
        "applied",
        "updated",
        "skipped",
        "failed",
        "removed",
        "verified",
    ] {
        assert!(
            summary.contains_key(field),
            "summary.{field} present: {env:#}"
        );
    }
    assert_eq!(env["summary"]["applied"], 1);
    assert_eq!(env["summary"]["failed"], 0);

    // Dry run on a fresh fixture: dryRun flips, the patch is Verified (not
    // Applied), and the envelope is still command=vendor.
    let fx2 = npm_fixture();
    let (code, env) = vendor_cli(fx2.root(), &["--dry-run"]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(env["command"], "vendor");
    assert_eq!(env["dryRun"], true, "dryRun mirrors --dry-run");
    assert_eq!(env["status"], "success");
    find_event(&env, "verified", None);
    assert_eq!(env["summary"]["verified"], 1);
    assert_eq!(env["summary"]["applied"], 0);

    // No manifest at all: same contract as apply — clean no-op, exit 0,
    // status noManifest (the envelope still identifies the command).
    let empty = tempfile::tempdir().unwrap();
    let (code, env) = vendor_cli(empty.path(), &[]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(env["command"], "vendor");
    assert_eq!(env["status"], "noManifest");
    assert!(events(&env).is_empty());
}

// ──────────────── vendor auto-force + already-applied lifecycle ────────────────

/// A package already patched IN PLACE by `apply` must vendor cleanly on the
/// first run — and the envelope must report it as `applied` (this run packed
/// the artifact and rewired the lock), NOT `skipped/already_vendored`. The
/// second run is the true in-sync rerun and reports `already_vendored`.
#[test]
fn vendor_after_in_place_apply_emits_applied_event() {
    let fx = npm_fixture();
    // Simulate a prior in-place `socket-patch apply`.
    std::fs::write(fx.installed_index(), PATCHED_INDEX).unwrap();

    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "{env:#}");
    let applied = find_event(&env, "applied", None);
    assert_eq!(applied["purl"], PURL);
    assert_eq!(
        env["summary"]["applied"], 1,
        "first vendor of an applied package counts as applied: {env:#}"
    );
    assert!(fx.tgz_path().exists(), "artifact packed");
    assert!(fx.state_path().exists(), "ledger entry recorded");
    // No mismatch warning: afterHash content is AlreadyPatched, not divergent.
    assert!(
        !events(&env)
            .iter()
            .any(|e| e["errorCode"] == "vendor_content_mismatch_overwritten"),
        "{env:#}"
    );

    // Second run: artifact + wiring already in sync.
    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "{env:#}");
    find_event(&env, "skipped", Some("already_vendored"));
    assert_eq!(env["summary"]["applied"], 0);
}

/// Installed content matching NEITHER hash (a patch built against different
/// bytes than the installed artifact — the flatted@3.3.1 case) still vendors:
/// vendoring commits the server's verified artifact without reading the
/// installed bytes, so the run exits 0 with an `applied` event and the
/// `vendor_prebuilt_downloaded` advisory, and the installed tree is left
/// untouched.
#[test]
fn mismatched_install_does_not_change_the_server_artifact() {
    let fx = npm_fixture();
    std::fs::write(
        fx.installed_index(),
        b"module.exports = () => 'divergent';\n",
    )
    .unwrap();

    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "{env:#}");
    let applied = find_event(&env, "applied", None);
    assert_eq!(applied["purl"], PURL);
    let warning = find_event(&env, "skipped", Some("vendor_prebuilt_downloaded"));
    assert!(
        warning["reason"]
            .as_str()
            .unwrap_or("")
            .contains("left-pad@1.3.0"),
        "warning names the package: {env:#}"
    );
    assert!(
        fx.tgz_path().exists(),
        "artifact packed despite the mismatch"
    );
    // The installed tree keeps its divergent bytes (only the stage changed).
    assert_eq!(
        std::fs::read(fx.installed_index()).unwrap(),
        b"module.exports = () => 'divergent';\n"
    );
}

/// Vendoring does not require the patch target in the installed package.
#[test]
fn vendor_uses_server_artifact_when_installed_file_is_missing() {
    for extra in [vec![], vec!["--force"]] {
        let fx = npm_fixture();
        std::fs::remove_file(fx.installed_index()).unwrap();
        let (code, env) = vendor_cli(fx.root(), &extra);
        assert_eq!(code, 0, "{env:#}");
        assert!(fx.tgz_path().exists());
        assert!(!fx.installed_index().exists());
    }
}

// ──────────────── percent-encoded scoped purls (Fix A integration) ────────────────

/// Build a fixture whose installed package is the SCOPED `@scope/left-pad`
/// while the manifest keys the patch by the API's percent-encoded purl
/// (`pkg:npm/%40scope/left-pad@1.3.0`) — exactly what `scan` writes.
fn npm_scoped_fixture() -> NpmFixture {
    let fx = npm_fixture_with_purls(&["pkg:npm/%40scope/left-pad@1.3.0"]);
    let root = fx.root();

    // Re-home the installed package under the scope dir.
    let scoped = root.join("node_modules/@scope/left-pad");
    std::fs::create_dir_all(scoped.parent().unwrap()).unwrap();
    std::fs::rename(root.join("node_modules/left-pad"), &scoped).unwrap();
    std::fs::write(
        scoped.join("package.json"),
        br#"{"name":"@scope/left-pad","version":"1.3.0"}"#,
    )
    .unwrap();

    // Re-key the lock entry to the scoped install path.
    let mut lock: Value = serde_json::from_slice(&fx.original_lock).unwrap();
    let packages = lock["packages"].as_object_mut().unwrap();
    let entry = packages.remove("node_modules/left-pad").unwrap();
    packages.insert("node_modules/@scope/left-pad".to_string(), entry);
    lock["packages"][""]["dependencies"] = json!({ "@scope/left-pad": "^1.3.0" });
    let mut lock_bytes = serde_json::to_vec_pretty(&lock).unwrap();
    lock_bytes.push(b'\n');
    std::fs::write(root.join("package-lock.json"), &lock_bytes).unwrap();

    fx
}

/// The API serves scoped purls percent-encoded and `scan` stores them
/// verbatim as manifest keys; vendor must decode them to find the installed
/// `node_modules/@scope/...` package and wire the lock — while the ledger
/// stays keyed by the verbatim encoded purl (manifest parity).
#[test]
fn vendor_resolves_percent_encoded_scope_purl() {
    let fx = npm_scoped_fixture();

    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "{env:#}");
    let applied = find_event(&env, "applied", None);
    assert_eq!(applied["purl"], "pkg:npm/%40scope/left-pad@1.3.0");

    // Artifact lands under the DECODED scope dir.
    let tgz = fx.root().join(format!(
        ".socket/vendor/npm/{UUID}/@scope/left-pad-1.3.0.tgz"
    ));
    assert!(tgz.exists(), "tarball at the decoded scoped path");

    // Lock rewired to the vendored artifact.
    let lock = fx.lock_value();
    assert_eq!(
        lock["packages"]["node_modules/@scope/left-pad"]["resolved"],
        json!(format!(
            "file:.socket/vendor/npm/{UUID}/@scope/left-pad-1.3.0.tgz"
        ))
    );

    // Ledger keyed by the VERBATIM encoded purl (manifest key parity).
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert!(
        state["entries"]["pkg:npm/%40scope/left-pad@1.3.0"].is_object(),
        "state keyed by the encoded manifest purl: {state:#}"
    );

    // Round-trip: revert restores the original (scoped) lock bytes.
    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "{env:#}");
    let lock = fx.lock_value();
    assert_eq!(
        lock["packages"]["node_modules/@scope/left-pad"]["resolved"],
        json!(REG_RESOLVED)
    );
    assert!(!fx.vendor_dir().join("npm").exists(), "artifacts removed");
}

// ─────────────────────────────────────────────────────────────────────
// 11. --dry-run --vex: skipped, not generated
// ─────────────────────────────────────────────────────────────────────

/// A dry run vendors nothing, so there is no vendored state to attest:
/// generating VEX here verified the deliberately untouched tree, spuriously
/// failed the whole command with `no_applicable_patches`, and would write an
/// attestation file during --dry-run (the same contract `apply --dry-run
/// --vex` already honors by skipping generation).
#[tokio::test]
async fn dry_run_vex_is_skipped_not_generated() {
    let fx = npm_fixture();
    let vex_path = fx.root().join("vendor-dry.vex.json");
    let mut args = vendor_args(fx.root());
    args.common.dry_run = true;
    args.vex.vex = Some(vex_path.clone());

    let code = vendor_run(args).await;
    assert_eq!(code, 0, "vendor --dry-run --vex must not fail");
    assert!(
        !vex_path.exists(),
        "--dry-run must never write an attestation file"
    );
    // The dry run itself stayed read-only.
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock untouched");
    assert!(!fx.vendor_dir().exists(), "no artifacts staged");
}

/// Embedded-VEX run advisories must ride the envelope's `vex.warnings`
/// under `--json`: `note_warning` silences stderr there, so without this
/// key the advisory has no channel at all. The vendor host populates
/// `VexSummary.warnings` (the scan host's raw-json arm mirrors it); a
/// clean product pins the skip-if-empty contract — no `warnings` key.
#[tokio::test]
async fn vendor_json_vex_warnings_ride_in_envelope() {
    // The stock fixture manifest has no vulnerability metadata, and VEX
    // refuses to attest a metadata-less patch (`no_applicable_patches`) —
    // inject one so the embedded generation actually runs.
    fn add_vulnerability(root: &Path) {
        let manifest_path = root.join(".socket/manifest.json");
        let mut m: Value = serde_json::from_str(
            &std::fs::read_to_string(&manifest_path).expect("read fixture manifest"),
        )
        .expect("parse fixture manifest");
        for (_, patch) in m["patches"].as_object_mut().expect("patches map") {
            patch["vulnerabilities"] = serde_json::json!({
                "GHSA-embd-warn-test": {
                    "cves": ["CVE-2024-77777"],
                    "summary": "embedded-vex warning fixture",
                    "severity": "high",
                    "description": "d",
                }
            });
        }
        std::fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&m).expect("serialize manifest"),
        )
        .expect("write fixture manifest");
    }

    let fx = npm_fixture();
    add_vulnerability(fx.root());
    let vex_path = fx.root().join("vendored.vex.json");
    let (code, env) = vendor_cli(
        fx.root(),
        &[
            "--vex",
            vex_path.to_str().expect("vex path is UTF-8"),
            "--vex-product",
            "not an iri at all",
        ],
    );
    assert_eq!(
        code, 0,
        "a non-IRI product warns, never hard-rejects: {env}"
    );
    let warnings = env["vex"]["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("vex.warnings must be present for a non-IRI product: {env}"));
    assert!(
        warnings.iter().any(|w| w["code"] == "product_not_iri"),
        "vendor vex.warnings must carry product_not_iri, got {warnings:?}"
    );

    // Clean-product control on a fresh fixture: no product advisory — but
    // the tree-sync disclosure legitimately fires (vendor rewires the
    // lockfile only; the live node_modules keeps pre-vendor bytes until a
    // reinstall), which doubles as a pin that the host folds EVERY
    // advisory kind in, not just product_not_iri. The skip-if-empty
    // contract (no key at all on a warning-free run) is pinned by the
    // apply-side control in e2e_embedded_vex.rs.
    let fx2 = npm_fixture();
    add_vulnerability(fx2.root());
    let vex2 = fx2.root().join("vendored2.vex.json");
    let (code2, env2) = vendor_cli(
        fx2.root(),
        &["--vex", vex2.to_str().expect("vex path is UTF-8")],
    );
    assert_eq!(code2, 0, "clean embedded vex run must succeed: {env2}");
    let warnings2 = env2["vex"]["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("out-of-sync disclosure must ride the envelope: {env2}"));
    assert!(
        warnings2.iter().all(|w| w["code"] != "product_not_iri"),
        "auto-detected product must not warn: {warnings2:?}"
    );
    assert!(
        warnings2
            .iter()
            .any(|w| w["code"] == "vendored_tree_out_of_sync"),
        "the pre-reinstall tree must surface the sync disclosure: {warnings2:?}"
    );
}

/// REGRESSION (#1511): vendored npm's half of #1481. Under
/// `install-strategy=nested` one workspace member's registry copy is
/// vendored while another member depends on a `file:` directory holding
/// the same release. npm links that directory in place of a registry
/// copy, so it stays unpatched: neither the run's `--vex` nor a standalone
/// `vex` may attest the purl.
#[tokio::test]
async fn vendor_npm_file_directory_copy_is_not_attested() {
    let fx = npm_fixture();
    // VEX refuses a metadata-less patch, so give it a vulnerability.
    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(fx.manifest_path()).unwrap()).unwrap();
    for (_, patch) in manifest["patches"].as_object_mut().unwrap() {
        patch["vulnerabilities"] = json!({
            "GHSA-file-dir-copy": {
                "cves": ["CVE-2024-15110"],
                "summary": "file: directory copy fixture",
                "severity": "high",
                "description": "d",
            }
        });
    }
    std::fs::write(
        fx.manifest_path(),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    // npm 10's nested-workspace lock: `a`'s registry copy, and `b`'s
    // versionless link to `lpdir`, whose own entry carries the release.
    let mut lock = fx.lock_value();
    let packages = lock["packages"].as_object_mut().unwrap();
    let registry = packages.remove("node_modules/left-pad").unwrap();
    packages.insert(
        "".into(),
        json!({
            "name": "fixture", "version": "1.0.0", "workspaces": ["packages/*"]
        }),
    );
    packages.insert(
        "lpdir".into(),
        json!({ "name": "left-pad", "version": "1.3.0" }),
    );
    packages.insert(
        "node_modules/a".into(),
        json!({ "resolved": "packages/a", "link": true }),
    );
    packages.insert(
        "node_modules/b".into(),
        json!({ "resolved": "packages/b", "link": true }),
    );
    packages.insert(
        "packages/a".into(),
        json!({
            "name": "a", "version": "1.0.0", "dependencies": { "left-pad": "1.3.0" }
        }),
    );
    packages.insert("packages/a/node_modules/left-pad".into(), registry);
    packages.insert(
        "packages/b".into(),
        json!({
            "name": "b", "version": "1.0.0", "dependencies": { "left-pad": "file:../../lpdir" }
        }),
    );
    packages.insert(
        "packages/b/node_modules/left-pad".into(),
        json!({ "resolved": "lpdir", "link": true }),
    );
    std::fs::write(fx.lock_path(), serde_json::to_vec_pretty(&lock).unwrap()).unwrap();
    // The installed tree: `a`'s registry copy, `b`'s link target.
    for dir in ["packages/a/node_modules/left-pad", "lpdir"] {
        let pkg = fx.root().join(dir);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            br#"{"name":"left-pad","version":"1.3.0"}"#,
        )
        .unwrap();
        std::fs::write(pkg.join("index.js"), ORIG_INDEX).unwrap();
    }

    let vex_path = fx.root().join("vendored.vex.json");
    let (code, env) = vendor_cli(
        fx.root(),
        &["--vex", vex_path.to_str().expect("vex path is UTF-8")],
    );
    let wired = fx.lock_value();
    assert_eq!(
        wired["packages"]["packages/a/node_modules/left-pad"]["resolved"],
        json!(format!("file:{}", rel_tgz())),
        "the registry copy is still vendored: {env}"
    );
    // The in-run VEX ran and withheld the ref, naming the unpatched copy;
    // with nothing left to attest it fails closed, as for a `file:`
    // tarball or URL copy.
    assert_eq!(code, 1, "{env}");
    assert_eq!(env["error"]["code"], "no_applicable_patches", "{env}");
    assert!(
        env["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|w| {
                w["code"] == "patched_ref_unattributable"
                    && w["detail"]
                        .as_str()
                        .is_some_and(|d| d.contains("`packages/b/node_modules/left-pad`"))
            })),
        "{env}"
    );
    // No document is written when no statement survives, so a missing
    // file is the expected "attests nothing" outcome.
    let attested = |path: &Path| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .is_some_and(|doc| doc.to_string().contains(PURL))
    };
    assert!(
        !attested(&vex_path),
        "in-run VEX must not attest a purl whose file: directory copy stays unpatched: {env}"
    );

    // `vendor --check` fails, naming the copy rather than claiming nothing
    // wires the artifact and prescribing a re-vendor that cannot reach it.
    let (check, check_env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(check, 1, "{check_env}");
    let reason = check_env["events"][0]["reason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.starts_with("copy unpatched:")
            && reason.contains("`packages/b/node_modules/left-pad`"),
        "{check_env}"
    );
    let standalone = fx.root().join("standalone.vex.json");
    let (_, stdout, stderr) = run_cli(
        fx.root(),
        &[
            "vex",
            "--cwd",
            fx.root().to_str().unwrap(),
            "--output",
            standalone.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        !attested(&standalone),
        "standalone vex must not attest it either\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("`packages/b/node_modules/left-pad`") && stderr.contains("UNPATCHED"),
        "the unpatched copy is named\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// 12. fail-closed --vendor-source=service refuses --offline
// ─────────────────────────────────────────────────────────────────────

/// `--vendor-source=service` promises "prebuilt service artifacts only",
/// and `--offline` forbids the network the service needs — the combination
/// can never be satisfied. It must refuse up front; silently falling back
/// to a local build (what `service_enabled() == false` otherwise causes in
/// every backend) violates the fail-closed contract.
#[tokio::test]
async fn offline_service_mode_refuses_instead_of_building() {
    let fx = npm_fixture();
    let mut args = vendor_args(fx.root());
    args.common.vendor_source = "service".to_string();
    args.common.offline = true;

    let code = vendor_run(args).await;
    assert_ne!(
        code, 0,
        "--offline --vendor-source=service cannot be satisfied and must refuse"
    );
    assert!(
        !fx.tgz_path().exists(),
        "service mode must not silently build a local artifact"
    );
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock untouched");
}

// ─────────────────────────────────────────────────────────────────────
// 13. gem through `scan --mode vendored` (mock-proxy API, hermetic bundler layout)
// ─────────────────────────────────────────────────────────────────────

const GEM_UUID: &str = "35353535-3535-4335-8335-353535353535";
const GEM_PURL: &str = "pkg:gem/demo-gem@1.0.0";
/// The platform-qualified spelling production publishes for pure-ruby gems
/// (e.g. `pkg:gem/activestorage@6.0.3?platform=ruby`). `?platform=ruby` is
/// the portable default and must vendor exactly like the bare purl.
const GEM_PURL_QUALIFIED: &str = "pkg:gem/demo-gem@1.0.0?platform=ruby";
const GEM_ORIG: &[u8] = b"module DemoGem\n  STATUS = \"orig\"\nend\n";
const GEM_PATCHED: &[u8] = b"module DemoGem\n  STATUS = \"patched\"\nend\n";
const GEM_GEMSPEC: &str = "Gem::Specification.new do |s|\n  s.name = \"demo-gem\"\n  s.version = \"1.0.0\"\n  s.summary = \"in-process scan --mode vendored fixture\"\n  s.authors = [\"socket-patch e2e\"]\n  s.require_paths = [\"lib\"]\nend\n";
const GEM_GEMFILE: &str = "source \"https://rubygems.org\"\n\ngem \"demo-gem\", \"~> 1.0\"\n";
/// Hand-pinned bundler lock grammar (no CHECKSUMS — the 2.x/3.x default).
const GEM_LOCK: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    demo-gem (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  demo-gem (~> 1.0)\n\nBUNDLED WITH\n   2.6.2\n";

/// A vendorable gem project in bundler's deployment layout — no real ruby
/// needed: the crawler discovers `vendor/bundle/<engine>/<ver>/gems/` under a
/// project with a Gemfile, and the vendor backend reads the stub gemspec from
/// the sibling `specifications/` dir.
struct GemFixture {
    tmp: tempfile::TempDir,
}

impl GemFixture {
    fn root(&self) -> &Path {
        self.tmp.path()
    }
    fn gemfile_path(&self) -> PathBuf {
        self.root().join("Gemfile")
    }
    fn lock_path(&self) -> PathBuf {
        self.root().join("Gemfile.lock")
    }
    fn installed_lib(&self) -> PathBuf {
        self.root()
            .join("vendor/bundle/ruby/3.4.0/gems/demo-gem-1.0.0/lib/demo_gem.rb")
    }
    fn copy_rel() -> String {
        format!(".socket/vendor/gem/{GEM_UUID}/demo-gem-1.0.0")
    }
    fn vendored_lib(&self) -> PathBuf {
        self.root().join(Self::copy_rel()).join("lib/demo_gem.rb")
    }
    fn state_path(&self) -> PathBuf {
        self.root().join(".socket/vendor/state.json")
    }
}

fn gem_fixture() -> GemFixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    std::fs::write(root.join("Gemfile"), GEM_GEMFILE).unwrap();
    std::fs::write(root.join("Gemfile.lock"), GEM_LOCK).unwrap();
    let home = root.join("vendor/bundle/ruby/3.4.0");
    std::fs::create_dir_all(home.join("gems/demo-gem-1.0.0/lib")).unwrap();
    std::fs::write(home.join("gems/demo-gem-1.0.0/lib/demo_gem.rb"), GEM_ORIG).unwrap();
    std::fs::create_dir_all(home.join("specifications")).unwrap();
    std::fs::write(
        home.join("specifications/demo-gem-1.0.0.gemspec"),
        GEM_GEMSPEC,
    )
    .unwrap();
    GemFixture { tmp }
}

/// Mount discovery (batch), per-package search, and the full view (inline
/// `blobContent`, so `scan --mode vendored` runs against the mock alone) for the
/// demo gem — the gem mirror of `scan_vendor_e2e::mount_patch_api`.
///
/// `patch_purl` is the purl the SERVED patch records carry ([`GEM_PURL`] or
/// [`GEM_PURL_QUALIFIED`]); the batch response's outer package purl stays the
/// bare purl the crawler requested, mirroring production.
async fn mount_gem_patch_api(mock: &wiremock::MockServer, patch_purl: &str) {
    mount_gem_patch_api_at(mock, patch_purl, GEM_UUID, None).await;
}

/// [`mount_gem_patch_api`] serving patch `uuid`. With `unserved` set, the
/// patch service answers that status (`pending_build`, `build_failed`, …)
/// for the patch instead of serving its prebuilt `.gem`.
async fn mount_gem_patch_api_at(
    mock: &wiremock::MockServer,
    patch_purl: &str,
    uuid: &str,
    unserved: Option<&str>,
) {
    use base64::Engine as _;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, ResponseTemplate};

    let fx = gem_fixture();
    let record: socket_patch_core::manifest::schema::PatchRecord = serde_json::from_value(json!({
        "uuid": uuid, "exportedAt": "2026-01-01T00:00:00Z",
        "files": { "lib/demo_gem.rb": { "beforeHash": compute_git_sha256_from_bytes(GEM_ORIG), "afterHash": compute_git_sha256_from_bytes(GEM_PATCHED) } },
        "vulnerabilities": {}, "description": "gem vendor patch", "license": "MIT", "tier": "free"
    })).unwrap();
    let blobs = std::collections::HashMap::from([(
        compute_git_sha256_from_bytes(GEM_PATCHED),
        GEM_PATCHED.to_vec(),
    )]);
    let sources = socket_patch_core::patch::apply::PatchSources {
        blobs_path: fx.root(),
        mem_blobs: Some(&blobs),
    };
    match unserved {
        None => {
            prebuilt_common::mount_record(
                mock,
                patch_purl,
                &record,
                fx.installed_lib().parent().unwrap().parent().unwrap(),
                &sources,
            )
            .await
        }
        Some(status) => {
            Mock::given(method("POST"))
                .and(path_regex(r"/(patch|patches)/package$"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({ "results": { uuid: { "status": status } } })),
                )
                .with_priority(1)
                .mount(mock)
                .await
        }
    }
    const ORG_SLUG: &str = "test-org";
    /// The exact percent-encoded by-package path segment for the BARE purl —
    /// the spelling the crawler synthesizes and the CLI queries with (the
    /// npm model in `scan_vendor_e2e`). Pinned exactly, not `path_regex(".+")`,
    /// so a change in what spelling the CLI queries goes red here.
    const GEM_ENCODED: &str = "pkg%3Agem%2Fdemo-gem%401.0.0";
    let before_hash = compute_git_sha256_from_bytes(GEM_ORIG);
    let after_hash = compute_git_sha256_from_bytes(GEM_PATCHED);
    let blob_b64 = base64::engine::general_purpose::STANDARD.encode(GEM_PATCHED);
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG_SLUG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{
                "purl": GEM_PURL,
                "patches": [{
                    "uuid": uuid,
                    "purl": patch_purl,
                    "tier": "free",
                    "cveIds": ["CVE-2026-0002"],
                    "ghsaIds": [],
                    "severity": "high",
                    "title": "gem vendor target"
                }]
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v0/orgs/{ORG_SLUG}/patches/by-package/{GEM_ENCODED}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "patches": [{
                "uuid": uuid,
                "purl": patch_purl,
                "publishedAt": "2026-01-01T00:00:00Z",
                "description": "gem vendor patch",
                "license": "MIT",
                "tier": "free",
                "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(mock)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG_SLUG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uuid": uuid,
            "purl": patch_purl,
            "publishedAt": "2026-01-01T00:00:00Z",
            "files": {
                "lib/demo_gem.rb": {
                    "beforeHash": before_hash,
                    "afterHash": after_hash,
                    "blobContent": blob_b64,
                }
            },
            "vulnerabilities": {
                "GHSA-gem-vendor-test": {
                    "cves": ["CVE-2026-0002"],
                    "summary": "gem vendor vuln",
                    "severity": "high",
                    "description": "details"
                }
            },
            "description": "gem vendor patch",
            "license": "MIT",
            "tier": "free",
        })))
        .mount(mock)
        .await;
}

fn run_scan_vendor(root: &Path, mock_uri: &str, extra: &[&str]) -> (i32, Value) {
    let mut argv = vec![
        "scan",
        "--json",
        "--mode",
        "vendored",
        "--yes",
        "--api-url",
        mock_uri,
        "--api-token",
        "fake-token",
        "--org",
        "test-org",
        "--cwd",
        root.to_str().unwrap(),
    ];
    argv.extend_from_slice(extra);
    let (code, stdout, stderr) = run_cli(root, &argv, &[]);
    let env: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "scan --mode vendored --json must emit JSON: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
    });
    (code, env)
}

/// The ledger check sits in front of every vendored backend, not only the
/// npm family the report used (#1638): a gem `scan --mode vendored` whose
/// `.gitignore` matches `state.json` refuses `vendor_ledger_gitignored`
/// before anything is written. The gem backend has no per-package check of
/// its own for a `.socket/` directory rule, so that refuses here too, as
/// `vendor_artifact_gitignored`.
#[tokio::test]
async fn scan_vendor_gem_refuses_a_gitignored_ledger() {
    for (gitignore, want) in [
        ("vendor/bundle/\nstate.json\n", "vendor_ledger_gitignored"),
        ("vendor/bundle/\n.socket/\n", "vendor_artifact_gitignored"),
    ] {
        let mock = wiremock::MockServer::start().await;
        mount_gem_patch_api(&mock, GEM_PURL).await;
        let fx = gem_fixture();
        if !git_project_ignoring(fx.root(), gitignore) {
            return;
        }
        let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
        assert_eq!(code, 1, "{gitignore:?}: {env:#}");
        assert_eq!(env["error"]["code"], want, "{env:#}");
        assert!(!fx.root().join(".socket/vendor").exists(), "{env:#}");
        assert_eq!(
            std::fs::read_to_string(fx.root().join("Gemfile.lock")).unwrap(),
            GEM_LOCK
        );
        assert_eq!(
            std::fs::read_to_string(fx.root().join("Gemfile")).unwrap(),
            GEM_GEMFILE
        );
    }
}

/// The demo gem locked for the ruby platform beside two platform gems,
/// which vendored mode refuses (`platform_gem_unsupported`).
const GEM_LOCK_RUBY_BESIDE_PLATFORMS: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    demo-gem (1.0.0)\n    demo-gem (1.0.0-arm64-darwin)\n    demo-gem (1.0.0-x86_64-linux)\n\nPLATFORMS\n  arm64-darwin\n  ruby\n  x86_64-linux\n\nDEPENDENCIES\n  demo-gem (~> 1.0)\n\nBUNDLED WITH\n   4.1.1\n";

/// Discovery for the demo gem with a patch for the ruby gem and one for
/// each of two platform gems, as the patch service publishes them. No view
/// is mounted: a gem the lock refuses is refused before any view is asked
/// for.
async fn mount_gem_platform_patches(mock: &wiremock::MockServer) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    const PLATFORM_PATCHES: [(&str, &str); 3] = [
        ("ruby", GEM_UUID),
        ("arm64-darwin", GEM_UUID2),
        ("x86_64-linux", "37373737-3737-4737-8737-373737373737"),
    ];
    let patches: Vec<Value> = PLATFORM_PATCHES
        .iter()
        .map(|(platform, uuid)| {
            json!({
                "uuid": uuid,
                "purl": format!("{GEM_PURL}?platform={platform}"),
                "tier": "free",
                "cveIds": ["CVE-2026-0002"],
                "ghsaIds": [],
                "severity": "high",
                "title": "gem vendor target"
            })
        })
        .collect();
    Mock::given(method("POST"))
        .and(path("/v0/orgs/test-org/patches/batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{ "purl": GEM_PURL, "patches": patches }],
            "canAccessPaidPatches": false,
        })))
        .mount(mock)
        .await;
    let listed: Vec<Value> = PLATFORM_PATCHES
        .iter()
        .map(|(platform, uuid)| {
            json!({
                "uuid": uuid,
                "purl": format!("{GEM_PURL}?platform={platform}"),
                "publishedAt": "2026-01-01T00:00:00Z",
                "description": "gem vendor patch",
                "license": "MIT",
                "tier": "free",
                "vulnerabilities": {}
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path(
            "/v0/orgs/test-org/patches/by-package/pkg%3Agem%2Fdemo-gem%401.0.0",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "patches": listed,
            "canAccessPaidPatches": false,
        })))
        .mount(mock)
        .await;
}

/// The arguments of a vendored scan of `root` against `mock_uri`, less
/// `--json`.
fn scan_vendor_argv<'a>(root: &'a Path, mock_uri: &'a str) -> Vec<&'a str> {
    vec![
        "scan",
        "--mode",
        "vendored",
        "--yes",
        "--api-url",
        mock_uri,
        "--api-token",
        "fake-token",
        "--org",
        "test-org",
        "--cwd",
        root.to_str().unwrap(),
    ]
}

/// A refusal `Gemfile.lock` gives for a gem is the gem's, whichever of its
/// builds a patch is for: a gem with a patch per locked build is refused
/// once, under the patch of its ruby gem, and counted as one failure
/// (#2436). Nothing is written.
#[tokio::test]
async fn scan_vendor_gem_lock_refusal_is_reported_once_per_gem() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_platform_patches(&mock).await;
    let fx = gem_fixture();
    std::fs::write(fx.lock_path(), GEM_LOCK_RUBY_BESIDE_PLATFORMS).unwrap();
    let uri = mock.uri();

    let (code, env) = run_scan_vendor(fx.root(), &uri, &[]);
    assert_eq!(code, 1, "{env:#}");
    let failed: Vec<&Value> = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "failed")
        .collect();
    assert_eq!(failed.len(), 1, "one refusal for the gem: {env:#}");
    assert_eq!(failed[0]["purl"], GEM_PURL_QUALIFIED, "{env:#}");
    assert_eq!(failed[0]["uuid"], GEM_UUID, "{env:#}");
    assert_eq!(
        failed[0]["errorCode"], "platform_gem_unsupported",
        "{env:#}"
    );
    assert_eq!(env["summary"]["failed"], 1, "{env:#}");

    let (code, stdout, stderr) = run_cli(fx.root(), &scan_vendor_argv(fx.root(), &uri), &[]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let refusals: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("platform_gem_unsupported"))
        .collect();
    assert_eq!(refusals.len(), 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        refusals[0].contains(&format!("[error] {GEM_PURL_QUALIFIED} (")),
        "{refusals:?}"
    );
    let all = format!("{stdout}{stderr}");
    assert!(
        all.contains("Nothing was vendored: 1 patch failed (see above)."),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // The dry run previews the same single refusal.
    let mut argv = scan_vendor_argv(fx.root(), &uri);
    argv.push("--dry-run");
    let (code, stdout, stderr) = run_cli(fx.root(), &argv, &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let previewed: Vec<&str> = stdout
        .lines()
        .filter(|line| line.contains("[would-refuse]"))
        .collect();
    assert_eq!(previewed.len(), 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        previewed[0].contains(&format!(
            "[would-refuse] {GEM_PURL_QUALIFIED} (platform_gem_unsupported)"
        )),
        "{previewed:?}"
    );
    argv.push("--json");
    let (code, stdout, stderr) = run_cli(fx.root(), &argv, &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let env: Value = serde_json::from_str(stdout.trim()).unwrap();
    let skipped: Vec<&Value> = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["errorCode"] == "platform_gem_unsupported")
        .collect();
    assert_eq!(skipped.len(), 1, "{env:#}");
    assert_eq!(skipped[0]["purl"], GEM_PURL_QUALIFIED, "{env:#}");

    assert!(!fx.root().join(".socket/vendor").exists());
    assert_eq!(
        std::fs::read_to_string(fx.lock_path()).unwrap(),
        GEM_LOCK_RUBY_BESIDE_PLATFORMS
    );
    assert_eq!(
        std::fs::read_to_string(fx.gemfile_path()).unwrap(),
        GEM_GEMFILE
    );
}

/// The closing line of a vendored scan counts a gem the lock check refused
/// beside the gem the run vendored, as the `--json` summary of the same
/// run does (#2589): the refusal is made before the vendor step, and the
/// line said `Vendored 1 package.` over two patched gems and an exit of 1.
#[tokio::test]
async fn scan_vendor_gem_closing_line_counts_a_lock_refusal() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    const OTHER_PURL: &str = "pkg:gem/other-gem@2.0.0";
    const OTHER_PATCH_PURL: &str = "pkg:gem/other-gem@2.0.0?platform=ruby";
    // demo-gem is vendorable; other-gem is locked as its ruby gem beside a
    // platform gem, which vendored mode refuses.
    const LOCK: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    demo-gem (1.0.0)\n    other-gem (2.0.0)\n    other-gem (2.0.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n  x86_64-linux\n\nDEPENDENCIES\n  demo-gem (~> 1.0)\n  other-gem (= 2.0.0)\n\nBUNDLED WITH\n   4.1.1\n";
    let project = || {
        let fx = gem_fixture();
        let gemfile = format!("{GEM_GEMFILE}gem \"other-gem\", \"2.0.0\"\n");
        std::fs::write(fx.gemfile_path(), gemfile).unwrap();
        std::fs::write(fx.lock_path(), LOCK).unwrap();
        let home = fx.root().join("vendor/bundle/ruby/3.4.0");
        std::fs::create_dir_all(home.join("gems/other-gem-2.0.0/lib")).unwrap();
        std::fs::write(home.join("gems/other-gem-2.0.0/lib/other_gem.rb"), GEM_ORIG).unwrap();
        std::fs::write(
            home.join("specifications/other-gem-2.0.0.gemspec"),
            GEM_GEMSPEC
                .replace("demo-gem", "other-gem")
                .replace("1.0.0", "2.0.0"),
        )
        .unwrap();
        fx
    };

    let mock = wiremock::MockServer::start().await;
    let offer = |purl: &str, patch_purl: &str, uuid: &str| {
        json!({
            "purl": purl,
            "patches": [{
                "uuid": uuid,
                "purl": patch_purl,
                "tier": "free",
                "cveIds": ["CVE-2026-0002"],
                "ghsaIds": [],
                "severity": "high",
                "title": "gem vendor target"
            }]
        })
    };
    // Ahead of the one-gem discovery `mount_gem_patch_api` mounts. No view
    // of other-gem's patch is mounted: a refused gem's is never asked for.
    Mock::given(method("POST"))
        .and(path("/v0/orgs/test-org/patches/batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [
                offer(GEM_PURL, GEM_PURL_QUALIFIED, GEM_UUID),
                offer(OTHER_PURL, OTHER_PATCH_PURL, GEM_UUID2),
            ],
            "canAccessPaidPatches": false,
        })))
        .with_priority(1)
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v0/orgs/test-org/patches/by-package/pkg%3Agem%2Fother-gem%402.0.0",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "patches": [{
                "uuid": GEM_UUID2,
                "purl": OTHER_PATCH_PURL,
                "publishedAt": "2026-01-01T00:00:00Z",
                "description": "gem vendor patch",
                "license": "MIT",
                "tier": "free",
                "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(&mock)
        .await;
    mount_gem_patch_api(&mock, GEM_PURL_QUALIFIED).await;
    let uri = mock.uri();

    let fx = project();
    let (code, stdout, stderr) = run_cli(fx.root(), &scan_vendor_argv(fx.root(), &uri), &[]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stderr.contains(&format!(
            "[error] {OTHER_PATCH_PURL} (platform_gem_unsupported)"
        )),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("Vendored 1 package; 1 failed.\n"),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(fx.vendored_lib().exists(), "demo-gem is vendored");

    // What `--json` reports for the same run, on a fresh project.
    let fx = project();
    let (code, env) = run_scan_vendor(fx.root(), &uri, &[]);
    assert_eq!(code, 1, "{env:#}");
    assert_eq!(env["summary"]["applied"], 1, "{env:#}");
    assert_eq!(env["summary"]["failed"], 1, "{env:#}");
}

/// A gem `scan --mode vendored` run at patch A, then the bytes of the
/// files that wiring owns: Gemfile, lock, ledger and the vendored lib.
async fn gem_vendored_at_a() -> (GemFixture, [Vec<u8>; 4]) {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL).await;
    let fx = gem_fixture();
    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "vendoring patch A must succeed: {env:#}");
    let wired = gem_wired_bytes(&fx);
    (fx, wired)
}

fn gem_wired_bytes(fx: &GemFixture) -> [Vec<u8>; 4] {
    [
        std::fs::read(fx.gemfile_path()).unwrap(),
        std::fs::read(fx.lock_path()).unwrap(),
        std::fs::read(fx.state_path()).unwrap(),
        std::fs::read(fx.vendored_lib()).unwrap(),
    ]
}

/// The superseding patch of the demo gem in the #1235 tests.
const GEM_UUID2: &str = "36363636-3636-4636-8636-363636363636";

/// #1235: the #954 skip holds for every vendored backend, not only the npm
/// family. A gem vendored at patch A, re-scanned once the API offers a
/// superseding patch B whose prebuilt `.gem` the service is still building
/// (`pending_build`) or cannot serve (`build_failed`, `not_found`), keeps A
/// in force: one `skipped` event under the unserved code naming both
/// patches, exit 0, and the Gemfile, lock, ledger and artifact untouched.
#[tokio::test]
async fn scan_vendor_gem_keeps_the_older_patch_while_the_superseding_one_is_unserved() {
    for (status, code) in [
        ("pending_build", "vendor_prebuilt_pending"),
        ("build_failed", "vendor_prebuilt_unavailable"),
        ("not_found", "vendor_prebuilt_unavailable"),
    ] {
        let (fx, wired) = gem_vendored_at_a().await;
        let mock = wiremock::MockServer::start().await;
        mount_gem_patch_api_at(&mock, GEM_PURL, GEM_UUID2, Some(status)).await;
        let (exit, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
        assert_eq!(exit, 0, "{status}: the older patch is kept: {env:#}");
        let skipped = find_event(&env, "skipped", Some(code));
        assert_eq!(skipped["purl"], GEM_PURL, "{status}: {skipped}");
        assert!(
            skipped.to_string().contains(GEM_UUID) && skipped.to_string().contains(GEM_UUID2),
            "{status}: names the kept and the unserved patch: {skipped}"
        );
        assert_eq!(env["summary"]["failed"], 0, "{status}: {env:#}");
        assert_eq!(gem_wired_bytes(&fx), wired, "{status}: wiring untouched");
    }
}

/// The #1235 skip keeps only an older vendoring that is still wired: once
/// the Gemfile pair no longer points at `.socket/vendor/` the gem is patched
/// in neither mode, so the unserved upgrade still fails with the stable
/// `vendor_prebuilt_required` code, and no unserved marker leaks out.
#[tokio::test]
async fn scan_vendor_gem_unserved_upgrade_fails_when_the_old_patch_is_unwired() {
    let (fx, _) = gem_vendored_at_a().await;
    std::fs::write(fx.gemfile_path(), GEM_GEMFILE).unwrap();
    std::fs::write(fx.lock_path(), GEM_LOCK).unwrap();
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api_at(&mock, GEM_PURL, GEM_UUID2, Some("pending_build")).await;
    let (exit, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(exit, 1, "an unwired older patch is not kept: {env:#}");
    let failed = find_event(&env, "failed", Some("vendor_prebuilt_required"));
    assert_eq!(failed["purl"], GEM_PURL);
    assert!(failed.to_string().contains("still building"), "{failed}");
    assert!(
        events(&env)
            .iter()
            .all(|e| e["errorCode"] != "vendor_prebuilt_pending"),
        "no unserved marker leaks out of a real failure: {env:#}"
    );
}

/// A first gem vendor whose `.gem` is still building has no older patch to
/// keep: it fails with the stable `vendor_prebuilt_required` code (#1235).
#[tokio::test]
async fn scan_vendor_gem_unserved_first_vendor_still_fails() {
    let fx = gem_fixture();
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api_at(&mock, GEM_PURL, GEM_UUID, Some("pending_build")).await;
    let (exit, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(exit, 1, "{env:#}");
    let failed = find_event(&env, "failed", Some("vendor_prebuilt_required"));
    assert!(failed.to_string().contains("still building"), "{failed}");
    assert_eq!(
        std::fs::read_to_string(fx.gemfile_path()).unwrap(),
        GEM_GEMFILE
    );
    assert_eq!(std::fs::read_to_string(fx.lock_path()).unwrap(), GEM_LOCK);
}

/// The locks of #2075: the gem home holds demo-gem 1.0.0 (Ruby ships it,
/// or another project installed it), and this project's lock doesn't
/// resolve that version. Each is `(label, Gemfile, Gemfile.lock)`.
fn gem_unlocked_projects() -> Vec<(&'static str, String, String)> {
    let other = "GEM\n  remote: https://rubygems.org/\n  specs:\n    other-gem (2.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  other-gem\n\nBUNDLED WITH\n   2.6.2\n";
    let newer = GEM_LOCK.replace("demo-gem (1.0.0)", "demo-gem (1.2.0)");
    vec![
        (
            "the project doesn't use the gem",
            "source \"https://rubygems.org\"\n\ngem \"other-gem\"\n".to_string(),
            other.to_string(),
        ),
        (
            "the lock resolves a newer version",
            GEM_GEMFILE.to_string(),
            newer.clone(),
        ),
        (
            "a CRLF lock that resolves a newer version",
            GEM_GEMFILE.to_string(),
            newer.replace('\n', "\r\n"),
        ),
    ]
}

/// A [`gem_fixture`] whose Gemfile pair is one of [`gem_unlocked_projects`].
fn gem_unlocked_fixture(gemfile: &str, lock: &str) -> GemFixture {
    let fx = gem_fixture();
    std::fs::write(fx.gemfile_path(), gemfile).unwrap();
    std::fs::write(fx.lock_path(), lock).unwrap();
    fx
}

/// The paths of the requests `mock` received.
async fn requested_paths(mock: &wiremock::MockServer) -> Vec<String> {
    mock.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| r.url.path().to_string())
        .collect()
}

/// #2075: `scan --mode vendored` on a project whose gem home holds a
/// patchable gem version the lock doesn't resolve. The gem is skipped as
/// `vendor_gem_version_not_locked` (exit 0, nothing failed), its patch is
/// never downloaded, and the project is left byte-identical. It used to
/// fail the run: "Gemfile.lock GEM specs has no entry", exit 1.
#[tokio::test]
async fn scan_vendor_gem_skips_a_version_the_lock_does_not_resolve() {
    for (label, gemfile, lock) in gem_unlocked_projects() {
        let mock = wiremock::MockServer::start().await;
        mount_gem_patch_api(&mock, GEM_PURL).await;
        let fx = gem_unlocked_fixture(&gemfile, &lock);

        let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
        assert_eq!(code, 0, "{label}: {env:#}");
        assert_eq!(env["status"], "success", "{label}: {env:#}");
        assert_eq!(env["summary"]["failed"], 0, "{label}: {env:#}");
        let skipped = find_event(&env, "skipped", Some("vendor_gem_version_not_locked"));
        assert_eq!(skipped["purl"], GEM_PURL, "{label}: {skipped}");
        assert_eq!(skipped["details"]["mode"], "vendored", "{label}: {skipped}");
        let detail = skipped["reason"].as_str().unwrap_or_default();
        assert!(
            detail.contains("Gemfile.lock does not resolve demo-gem 1.0.0")
                && detail.contains("this project doesn't lock that version"),
            "{label}: the skip says why: {skipped}"
        );
        assert!(
            events(&env).iter().all(|e| e["action"] != "failed"),
            "{label}: {env:#}"
        );

        assert_eq!(
            std::fs::read_to_string(fx.gemfile_path()).unwrap(),
            gemfile,
            "{label}: Gemfile untouched"
        );
        assert_eq!(
            std::fs::read_to_string(fx.lock_path()).unwrap(),
            lock,
            "{label}: Gemfile.lock untouched"
        );
        assert!(
            !fx.root().join(".socket").exists(),
            "{label}: nothing is written for a gem the project doesn't lock"
        );
        let downloads: Vec<String> = requested_paths(&mock)
            .await
            .into_iter()
            .filter(|p| p.contains("/patches/view/") || p.ends_with("/package"))
            .collect();
        assert!(
            downloads.is_empty(),
            "{label}: the skipped patch is never downloaded: {downloads:?}"
        );
    }
}

/// #2075 in human mode: one `[skip]` line that says why, no `Error:` line
/// and exit 0, wet run and dry run alike.
#[tokio::test]
async fn scan_vendor_gem_unlocked_version_skip_reads_as_a_skip() {
    let (_, gemfile, lock) = gem_unlocked_projects().remove(0);
    for (extra, headline) in [
        // The wet run ends on the empty-run line: with the one patch
        // skipped, there was nothing to vendor.
        (&[][..], "No vendorable patches in scope."),
        (
            &["--dry-run"][..],
            "Would download and vendor 0 of 1 patch (1 would be skipped)",
        ),
    ] {
        let mock = wiremock::MockServer::start().await;
        mount_gem_patch_api(&mock, GEM_PURL).await;
        let fx = gem_unlocked_fixture(&gemfile, &lock);
        let uri = mock.uri();
        let mut argv = vec![
            "scan",
            "--mode",
            "vendored",
            "--yes",
            "--api-url",
            uri.as_str(),
            "--api-token",
            "fake-token",
            "--org",
            "test-org",
            "--cwd",
            fx.root().to_str().unwrap(),
        ];
        argv.extend_from_slice(extra);
        let (code, stdout, stderr) = run_cli(fx.root(), &argv, &[]);
        let out = format!("{stdout}\n{stderr}");
        assert_eq!(code, 0, "{extra:?}:\n{out}");
        assert!(out.contains(headline), "{extra:?}:\n{out}");
        let line = stderr
            .lines()
            .find(|l| {
                l.contains(&format!(
                    "[skip] {GEM_PURL} (vendor_gem_version_not_locked): "
                ))
            })
            .unwrap_or_else(|| panic!("{extra:?}: no [skip] line for the gem:\n{out}"));
        assert!(
            line.contains("Gemfile.lock does not resolve demo-gem 1.0.0")
                && line.contains("this project doesn't lock that version"),
            "{extra:?}: {line}"
        );
        assert!(
            !["Error", "failed", "refuse", "has no entry"]
                .iter()
                .any(|bad| out.contains(bad)),
            "{extra:?}: a skip is not an error:\n{out}"
        );
        assert!(!fx.root().join(".socket").exists(), "{extra:?}");
    }
}

/// #2075 through `get <uuid> --mode vendored`, which judges the one patch
/// it names before its download phase: the same skip, exit 0 and nothing
/// written, in JSON and in human mode.
#[tokio::test]
async fn get_uuid_vendored_gem_skips_a_version_the_lock_does_not_resolve() {
    for (label, gemfile, lock) in gem_unlocked_projects() {
        for json_mode in [true, false] {
            let mock = wiremock::MockServer::start().await;
            mount_gem_patch_api(&mock, GEM_PURL).await;
            let fx = gem_unlocked_fixture(&gemfile, &lock);
            let uri = mock.uri();
            let mut argv = vec![
                "get",
                GEM_UUID,
                "--mode",
                "vendored",
                "--yes",
                "--api-url",
                uri.as_str(),
                "--api-token",
                "fake-token",
                "--org",
                "test-org",
                "--cwd",
                fx.root().to_str().unwrap(),
            ];
            if json_mode {
                argv.push("--json");
            }
            let (code, stdout, stderr) = run_cli(fx.root(), &argv, &[]);
            assert_eq!(code, 0, "{label}:\n{stdout}\n{stderr}");
            if json_mode {
                let env: Value = serde_json::from_str(stdout.trim()).unwrap();
                assert_eq!(env["status"], "success", "{label}: {env:#}");
                let skipped = find_event(&env, "skipped", Some("vendor_gem_version_not_locked"));
                assert_eq!(skipped["purl"], GEM_PURL, "{label}: {skipped}");
                assert_eq!(skipped["details"]["mode"], "vendored", "{label}");
                assert_eq!(env["summary"]["failed"], 0, "{label}: {env:#}");
            } else {
                assert!(
                    stderr.contains(&format!(
                        "[skip] {GEM_PURL} (vendor_gem_version_not_locked): "
                    )) && !stderr.contains("Error"),
                    "{label}:\n{stdout}\n{stderr}"
                );
            }
            assert_eq!(
                std::fs::read_to_string(fx.lock_path()).unwrap(),
                lock,
                "{label}: Gemfile.lock untouched"
            );
            assert!(!fx.root().join(".socket").exists(), "{label}");
        }
    }
}

/// #2075: the dry run reports what the wet run does. It used to say it
/// would vendor the gem the wet run then failed on.
#[tokio::test]
async fn scan_vendor_gem_dry_run_previews_the_unlocked_version_skip() {
    for (label, gemfile, lock) in gem_unlocked_projects() {
        let mock = wiremock::MockServer::start().await;
        mount_gem_patch_api(&mock, GEM_PURL).await;
        let fx = gem_unlocked_fixture(&gemfile, &lock);

        let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &["--dry-run"]);
        assert_eq!(code, 0, "{label}: {env:#}");
        let skipped = find_event(&env, "skipped", Some("vendor_gem_version_not_locked"));
        assert_eq!(skipped["purl"], GEM_PURL, "{label}: {skipped}");
        assert!(
            events(&env)
                .iter()
                .all(|e| e["action"] != "verified" && e["action"] != "failed"),
            "{label}: the dry run must not say it would vendor the gem: {env:#}"
        );
        assert!(!fx.root().join(".socket").exists(), "{label}");
    }
}

/// #2075 through `vendor`: a manifest record (an agent-mode patch of the
/// shared gem home, say) for a version the lock doesn't resolve is the
/// same skip, exit 0, and the Gemfile pair stays byte-identical.
#[tokio::test]
async fn vendor_gem_skips_a_version_the_lock_does_not_resolve() {
    for (label, gemfile, lock) in gem_unlocked_projects() {
        let fx = gem_unlocked_fixture(&gemfile, &lock);
        let after = compute_git_sha256_from_bytes(GEM_PATCHED);
        std::fs::create_dir_all(fx.root().join(".socket/blobs")).unwrap();
        std::fs::write(fx.root().join(".socket/blobs").join(&after), GEM_PATCHED).unwrap();
        std::fs::write(
            fx.root().join(".socket/manifest.json"),
            serde_json::to_vec_pretty(&json!({ "patches": { GEM_PURL: {
                "uuid": GEM_UUID, "exportedAt": "2026-01-01T00:00:00Z",
                "files": { "lib/demo_gem.rb": {
                    "beforeHash": compute_git_sha256_from_bytes(GEM_ORIG), "afterHash": after,
                } },
                "vulnerabilities": {}, "description": "gem vendor patch", "license": "MIT",
                "tier": "free",
            } } }))
            .unwrap(),
        )
        .unwrap();

        for extra in [&["--dry-run"][..], &[]] {
            let (code, env) = vendor_cli(fx.root(), extra);
            assert_eq!(code, 0, "{label} {extra:?}: {env:#}");
            let skipped = find_event(&env, "skipped", Some("vendor_gem_version_not_locked"));
            assert_eq!(skipped["purl"], GEM_PURL, "{label} {extra:?}: {skipped}");
            assert_eq!(env["summary"]["failed"], 0, "{label} {extra:?}: {env:#}");
            assert_eq!(
                std::fs::read_to_string(fx.gemfile_path()).unwrap(),
                gemfile,
                "{label} {extra:?}: Gemfile untouched"
            );
            assert_eq!(
                std::fs::read_to_string(fx.lock_path()).unwrap(),
                lock,
                "{label} {extra:?}: Gemfile.lock untouched"
            );
            assert!(
                !fx.root().join(".socket/vendor").exists(),
                "{label} {extra:?}: nothing vendored"
            );
        }
    }
}

/// `scan --mode vendored` end to end on a gem project: discover → download →
/// vendor lands the gem pair edit (Gemfile pin + `path:`, lock PATH section
/// + `(= …)!` DEPENDENCIES pin) and the patched artifact dir, keyed in the
/// ledger by the gem purl; a re-run is an `already_vendored` no-op; and
/// `vendor --revert` (the vendored entry's exit path) byte-restores both
/// halves and prunes the vendor tree. Manifest-agnostic on purpose: the
/// vendored mode never writes `.socket/manifest.json` (its ledger owns the
/// entries), so nothing here reads one.
#[tokio::test]
async fn scan_vendor_gem_end_to_end_and_reverts() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL).await;
    let fx = gem_fixture();

    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "scan --mode vendored must succeed: {env:#}");
    assert_eq!(env["status"], "success", "envelope: {env:#}");
    assert_eq!(env["summary"]["downloaded"], 1, "envelope: {env:#}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env:#}");
    assert_eq!(env["summary"]["failed"], 0, "envelope: {env:#}");

    // Artifact: patched bytes + the stub gemspec a path source needs.
    assert_eq!(
        std::fs::read(fx.vendored_lib()).unwrap(),
        GEM_PATCHED,
        "vendored lib must hold the patched bytes"
    );
    assert_eq!(
        std::fs::read_to_string(
            fx.root()
                .join(GemFixture::copy_rel())
                .join("demo-gem.gemspec")
        )
        .unwrap(),
        GEM_GEMSPEC,
        "stub gemspec materialized from specifications/"
    );

    // The MANDATORY pair edit.
    let gemfile = std::fs::read_to_string(fx.gemfile_path()).unwrap();
    assert!(
        gemfile.contains(&format!(
            "gem \"demo-gem\", \"1.0.0\", path: \"{}\"",
            GemFixture::copy_rel()
        )),
        "Gemfile line not rewritten to the exact-pin + path: form:\n{gemfile}"
    );
    let lock = std::fs::read_to_string(fx.lock_path()).unwrap();
    assert!(
        lock.contains(&format!(
            "PATH\n  remote: {}\n  specs:\n    demo-gem (1.0.0)",
            GemFixture::copy_rel()
        )),
        "canonical PATH section missing:\n{lock}"
    );
    assert!(
        lock.contains("\n  demo-gem (= 1.0.0)!"),
        "DEPENDENCIES pin missing:\n{lock}"
    );

    // The installed tree stays pristine (vendoring is not an in-place apply)
    // and the ledger entry is keyed by the served gem purl.
    assert_eq!(std::fs::read(fx.installed_lib()).unwrap(), GEM_ORIG);
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert_eq!(state["entries"][GEM_PURL]["ecosystem"], "gem");
    assert_eq!(state["entries"][GEM_PURL]["uuid"], GEM_UUID);

    // Idempotent re-run through the same JSON arm.
    let gemfile_wired = std::fs::read(fx.gemfile_path()).unwrap();
    let lock_wired = std::fs::read(fx.lock_path()).unwrap();
    let (code, env2) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "re-run must succeed: {env2:#}");
    assert_eq!(env2["summary"]["applied"], 0, "{env2:#}");
    assert!(
        env2["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "skipped" && e["errorCode"] == "already_vendored"),
        "re-run must be an already_vendored skip: {env2:#}"
    );
    assert_eq!(std::fs::read(fx.gemfile_path()).unwrap(), gemfile_wired);
    assert_eq!(std::fs::read(fx.lock_path()).unwrap(), lock_wired);

    // `vendor --revert` is the vendored entry's exit path — BOTH pair-edit
    // halves byte-restored, the vendor tree fully pruned.
    let (code, renv) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "revert must undo the vendored entry: {renv:#}");
    let removed = find_event(&renv, "removed", None);
    assert_eq!(removed["purl"], GEM_PURL);
    assert_eq!(
        std::fs::read(fx.gemfile_path()).unwrap(),
        GEM_GEMFILE.as_bytes(),
        "revert must byte-restore the Gemfile"
    );
    assert_eq!(
        std::fs::read(fx.lock_path()).unwrap(),
        GEM_LOCK.as_bytes(),
        "revert must byte-restore Gemfile.lock"
    );
    assert!(
        !fx.root().join(".socket/vendor").exists(),
        "the reverted vendor tree must be fully pruned"
    );
}

/// #627 follow-up: an in-sync package writes nothing on a re-run, so
/// `vendor --dry-run` must not predict the symlink refusal for it: once
/// the vendored `Gemfile.lock` is made a symlink, the dry run carries no
/// `vendor_would_refuse_symlinked_file` advisory and the wet run is a
/// no-op that keeps the link.
#[cfg(unix)]
#[tokio::test]
async fn vendor_dry_run_skips_symlink_advisory_for_in_sync_gem() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL).await;
    let fx = gem_fixture();
    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "stage vendor: {env:#}");
    // `vendor` works from the manifest: record the same patch there.
    let after = compute_git_sha256_from_bytes(GEM_PATCHED);
    std::fs::create_dir_all(fx.root().join(".socket/blobs")).unwrap();
    std::fs::write(fx.root().join(".socket/blobs").join(&after), GEM_PATCHED).unwrap();
    std::fs::write(
        fx.root().join(".socket/manifest.json"),
        serde_json::to_vec_pretty(&json!({ "patches": { GEM_PURL: {
            "uuid": GEM_UUID, "exportedAt": "2026-01-01T00:00:00Z",
            "files": { "lib/demo_gem.rb": {
                "beforeHash": compute_git_sha256_from_bytes(GEM_ORIG), "afterHash": after,
            } },
            "vulnerabilities": {}, "description": "gem vendor patch", "license": "MIT",
            "tier": "free",
        } } }))
        .unwrap(),
    )
    .unwrap();

    let shared = tempfile::tempdir().unwrap();
    let target = shared.path().join("Gemfile.lock");
    std::fs::rename(fx.lock_path(), &target).unwrap();
    std::os::unix::fs::symlink(&target, fx.lock_path()).unwrap();
    let wired = std::fs::read(&target).unwrap();

    let (code, env) = vendor_cli(fx.root(), &["--dry-run"]);
    assert_eq!(code, 0, "{env:#}");
    assert!(
        !env["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["errorCode"] == "vendor_would_refuse_symlinked_file"),
        "an in-sync package gets no symlink advisory: {env:#}"
    );

    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "an in-sync re-run writes nothing: {env:#}");
    assert!(
        std::fs::symlink_metadata(fx.lock_path())
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link is kept"
    );
    assert_eq!(std::fs::read(&target).unwrap(), wired);
}

/// Same in-process flow as [`scan_vendor_gem_end_to_end_and_reverts`], but
/// the served patch records carry the QUALIFIED gem purl (`?platform=ruby`)
/// — the spelling production has published since the 2026-08-18 gem catalog
/// republish. `platform=ruby` is the portable default: the vendor gate
/// refuses only non-empty, non-`ruby` platform qualifiers, so this must
/// vendor exactly like the bare purl (never `platform_gem_unsupported`);
/// the core-level twin is
/// `vendor::gem::tests::test_platform_ruby_gem_from_autofetch_staging_dir_vendors`.
#[tokio::test]
async fn scan_vendor_gem_qualified_platform_ruby_purl_vendors() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL_QUALIFIED).await;
    let fx = gem_fixture();

    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(
        code, 0,
        "scan --mode vendored must succeed on the qualified purl: {env:#}"
    );
    assert_eq!(env["status"], "success", "envelope: {env:#}");
    assert_eq!(env["summary"]["downloaded"], 1, "envelope: {env:#}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env:#}");
    assert_eq!(env["summary"]["failed"], 0, "envelope: {env:#}");
    // Positive assertion — an `applied` event for the qualified purl itself
    // (a `.all(errorCode != platform_gem_unsupported)` check would pass
    // vacuously on an empty event list).
    assert!(
        env["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "applied" && e["purl"] == GEM_PURL_QUALIFIED),
        "`platform=ruby` is the portable default and must vendor — expected \
         an `applied` event for {GEM_PURL_QUALIFIED}: {env:#}"
    );

    // The ledger entry is keyed by the SERVED (qualified) purl and
    // additionally records the qualifier-stripped `basePurl` (built by
    // `build_gem_purl`) — both halves of the mapping. (The ledger is the
    // vendored mode's owner of record; no manifest is consulted.)
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert_eq!(
        state["entries"][GEM_PURL_QUALIFIED]["uuid"], GEM_UUID,
        "ledger keys by the served (qualified) purl: {state:#}"
    );
    assert_eq!(
        state["entries"][GEM_PURL_QUALIFIED]["basePurl"], GEM_PURL,
        "ledger entry records the qualifier-stripped base purl: {state:#}"
    );

    // Artifact + pair edit land identically to the bare-purl flow. The
    // vendored copy path is derived from name@version, so a qualifier
    // leaking into it would surface in the lock's PATH remote below.
    assert_eq!(
        std::fs::read(fx.vendored_lib()).unwrap(),
        GEM_PATCHED,
        "vendored lib must hold the patched bytes"
    );
    assert_eq!(
        std::fs::read_to_string(
            fx.root()
                .join(GemFixture::copy_rel())
                .join("demo-gem.gemspec")
        )
        .unwrap(),
        GEM_GEMSPEC,
        "stub gemspec materialized from specifications/"
    );
    let gemfile = std::fs::read_to_string(fx.gemfile_path()).unwrap();
    assert!(
        gemfile.contains(&format!(
            "gem \"demo-gem\", \"1.0.0\", path: \"{}\"",
            GemFixture::copy_rel()
        )),
        "Gemfile line not rewritten to the exact-pin + path: form:\n{gemfile}"
    );
    let lock = std::fs::read_to_string(fx.lock_path()).unwrap();
    assert!(
        lock.contains(&format!(
            "PATH\n  remote: {}\n  specs:\n    demo-gem (1.0.0)",
            GemFixture::copy_rel()
        )),
        "canonical PATH section missing (or the qualifier leaked into the \
         vendored path):\n{lock}"
    );
    assert!(
        lock.contains("\n  demo-gem (= 1.0.0)!"),
        "DEPENDENCIES pin missing:\n{lock}"
    );
}

/// The QUALIFIED purl through `scan --mode vendored` + `vendor --revert`: a detached
/// ledger entry has NO manifest fallback, so the revert must find it via its
/// own key/`basePurl` alone. The bare-purl detached shape is covered by
/// [`scan_vendor_gem_detached_writes_no_manifest_and_reverts`]; this pins
/// the qualified-key variant production publishes today.
#[tokio::test]
async fn scan_vendor_gem_detached_qualified_purl_reverts() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL_QUALIFIED).await;
    let fx = gem_fixture();

    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(
        code, 0,
        "scan --mode vendored must succeed on the qualified purl: {env:#}"
    );
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env:#}");

    assert!(
        !fx.root().join(".socket/manifest.json").exists(),
        "detached mode must not write a manifest"
    );
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert_eq!(
        state["entries"][GEM_PURL_QUALIFIED]["detached"],
        json!(true),
        "detached entry keyed by the qualified purl: {state:#}"
    );
    assert_eq!(
        state["entries"][GEM_PURL_QUALIFIED]["basePurl"], GEM_PURL,
        "detached entry records the base purl: {state:#}"
    );
    assert_eq!(std::fs::read(fx.vendored_lib()).unwrap(), GEM_PATCHED);

    // `--revert` must locate the qualified-keyed detached entry (no manifest
    // to fall back to) and byte-restore both pair-edit halves.
    let (code, renv) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "revert must undo the detached entry: {renv:#}");
    assert_eq!(
        std::fs::read(fx.gemfile_path()).unwrap(),
        GEM_GEMFILE.as_bytes(),
        "revert must byte-restore the Gemfile"
    );
    assert_eq!(
        std::fs::read(fx.lock_path()).unwrap(),
        GEM_LOCK.as_bytes(),
        "revert must byte-restore Gemfile.lock"
    );
    assert!(!fx.root().join(".socket/vendor").exists());
}

/// `scan --mode vendored` on the gem project: no manifest is written,
/// the ledger entry is detached with the patch record embedded, the pair
/// edit still lands — and `vendor --revert` (the detached entry's only exit
/// path) byte-restores both files.
#[tokio::test]
async fn scan_vendor_gem_detached_writes_no_manifest_and_reverts() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL).await;
    let fx = gem_fixture();

    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "scan --mode vendored must succeed: {env:#}");
    assert_eq!(env["summary"]["applied"], 1, "envelope: {env:#}");

    assert!(
        !fx.root().join(".socket/manifest.json").exists(),
        "detached mode must not write a manifest"
    );
    assert!(
        !fx.root().join(".socket/blobs").exists(),
        "detached vendoring holds content in memory, never .socket/blobs"
    );
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert_eq!(state["entries"][GEM_PURL]["detached"], json!(true));
    assert!(
        state["entries"][GEM_PURL]["record"].is_object(),
        "detached entries embed the patch record: {state:#}"
    );
    assert_eq!(std::fs::read(fx.vendored_lib()).unwrap(), GEM_PATCHED);
    let lock = std::fs::read_to_string(fx.lock_path()).unwrap();
    assert!(
        lock.contains("\n  demo-gem (= 1.0.0)!"),
        "detached vendoring still lands the pair edit:\n{lock}"
    );

    // `--revert` is the detached entry's exit path: byte-restoration.
    let (code, renv) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "revert must undo the detached entry: {renv:#}");
    assert_eq!(
        std::fs::read(fx.gemfile_path()).unwrap(),
        GEM_GEMFILE.as_bytes(),
        "revert must byte-restore the Gemfile"
    );
    assert_eq!(
        std::fs::read(fx.lock_path()).unwrap(),
        GEM_LOCK.as_bytes(),
        "revert must byte-restore Gemfile.lock"
    );
    assert!(!fx.root().join(".socket/vendor").exists());
}

/// A wired gem whose committed copy went missing is rebuilt artifact-only,
/// and the ledger entry the run persists must still describe it: the
/// refreshed fingerprint (inventory) verifies against the rebuilt tree and
/// the first run's pair-edit records ride along, so `vendor --revert` still
/// byte-restores both files.
#[tokio::test]
async fn scan_vendor_gem_artifact_rebuild_keeps_ledger_verifiable_and_revertable() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL).await;
    let fx = gem_fixture();
    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "first vendor: {env:#}");
    let state1: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();

    std::fs::remove_file(fx.vendored_lib()).unwrap();
    let (code, env2) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "rebuild run: {env2:#}");
    assert_eq!(std::fs::read(fx.vendored_lib()).unwrap(), GEM_PATCHED);
    let state2: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    let entry2 = &state2["entries"][GEM_PURL];
    assert_eq!(
        entry2["wiring"], state1["entries"][GEM_PURL]["wiring"],
        "the pair-edit revert records survive the artifact-only rebuild"
    );
    assert!(
        entry2["artifact"]["fileInventory"].is_object(),
        "the rebuilt tree is inventoried: {entry2:#}"
    );

    // `repair` re-checks every ledger fingerprint: nothing to rebuild.
    let root = fx.root().to_str().unwrap();
    let (code, stdout, stderr) = run_cli(
        fx.root(),
        &["repair", "--json", "--dry-run", "--offline", "--cwd", root],
        &[],
    );
    assert_eq!(code, 0, "repair --dry-run: {stdout}\n{stderr}");
    assert!(
        !stdout.contains("wouldRebuild"),
        "the persisted fingerprint must verify: {stdout}"
    );

    let (code, renv) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "revert: {renv:#}");
    assert_eq!(
        std::fs::read(fx.gemfile_path()).unwrap(),
        GEM_GEMFILE.as_bytes()
    );
    assert_eq!(std::fs::read(fx.lock_path()).unwrap(), GEM_LOCK.as_bytes());
}

/// The same artifact-only rebuild with NO ledger entry to refresh (the
/// state file was lost) must not invent one: the refreshed entry carries
/// no wiring of its own, so recording it would give `vendor --revert` an
/// entry that deletes the copy while the Gemfile still points at it.
#[tokio::test]
async fn scan_vendor_gem_artifact_rebuild_without_ledger_entry_records_none() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL).await;
    let fx = gem_fixture();
    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "first vendor: {env:#}");

    std::fs::remove_file(fx.state_path()).unwrap();
    std::fs::remove_file(fx.vendored_lib()).unwrap();
    let (code, env2) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 1, "redownload refuses missing identity: {env2:#}");
    assert!(env2.to_string().contains("vendor_ledger_entry_missing"));
    assert!(!fx.vendored_lib().exists());
    let recorded = std::fs::read(fx.state_path())
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .map(|s| !s["entries"][GEM_PURL].is_null())
        .unwrap_or(false);
    assert!(!recorded, "no wiring-less ledger entry invented: {env2:#}");
}

/// The same rebuild when the ledger entry belongs to ANOTHER patch
/// generation (the run that wired this uuid never saved its entry): the
/// refreshed entry cannot inherit that entry's wiring, so recording it would
/// leave `vendor --revert` unable to unwire the Gemfile. The ledger keeps
/// the other-uuid entry, wiring intact.
#[tokio::test]
async fn scan_vendor_gem_artifact_rebuild_over_other_uuid_entry_keeps_ledger() {
    let mock = wiremock::MockServer::start().await;
    mount_gem_patch_api(&mock, GEM_PURL).await;
    let fx = gem_fixture();
    let (code, env) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 0, "first vendor: {env:#}");

    let mut state: Value =
        serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    let other = "99999999-9999-4999-8999-999999999999";
    state["entries"][GEM_PURL]["uuid"] = Value::String(other.to_string());
    let wiring = state["entries"][GEM_PURL]["wiring"].clone();
    assert!(
        wiring.as_array().is_some_and(|w| !w.is_empty()),
        "fixture entry is wired: {state:#}"
    );
    std::fs::write(fx.state_path(), serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    std::fs::remove_file(fx.vendored_lib()).unwrap();

    let (code, env2) = run_scan_vendor(fx.root(), &mock.uri(), &[]);
    assert_eq!(code, 1, "redownload refuses missing identity: {env2:#}");
    assert!(env2.to_string().contains("vendor_ledger_entry_missing"));
    assert!(!fx.vendored_lib().exists());
    let after: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert_eq!(
        after["entries"][GEM_PURL]["uuid"], other,
        "the other-uuid entry is not replaced: {env2:#}"
    );
    assert_eq!(
        after["entries"][GEM_PURL]["wiring"], wiring,
        "its wiring survives: {env2:#}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// hosted → vendored mode conversion (takeover reconciliation, pnpm v9)
// ─────────────────────────────────────────────────────────────────────
//
// The full migration a real project performs: `scan --mode hosted` first
// (wiremock API, v9 pnpm root lock — the shapes of
// `in_process_redirect_pnpm.rs`), then `vendor` over the hosted-redirected
// lock. Pins the npm-family takeover pre-revert (the pnpm twin of
// `mode_migration_npm.rs`):
//
//   * vendor PRE-REVERTS the live hosted redirect (surfaced as the
//     `vendor_takeover_reverted_redirect` advisory) before rewiring, so the
//     redirect ledger loses the converted purl's `records` entry AND its
//     `redirect_pnpm_resolution` edits (stale halves fed VEX/updates and
//     re-fired the takeover warning forever pre-fix) — the
//     `vendor_supersedes_redirect` warning can never fire, on the takeover
//     run or any later one,
//   * the vendor wiring `original` embeds the PRISTINE registry fragment —
//     not the grant-tokenized hosted splice — and a re-vendor
//     (`already_vendored`) is silent,
//   * `vendor --revert` therefore restores the REGISTRY lock byte-exactly
//     (never an expiring hosted URL with no CLI path back to registry
//     state).
mod hosted_to_vendor_conversion {
    use super::*;
    use serial_test::serial;
    use socket_patch_cli::commands::scan::{run as scan_run, ScanArgs, ScanMode};
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ORG: &str = "test-org";
    const CONV_NAME: &str = "conv-pnpm-takeover";
    const CONV_VERSION: &str = "1.0.0";
    const CONV_PURL: &str = "pkg:npm/conv-pnpm-takeover@1.0.0";
    const CONV_UUID: &str = "44444444-4444-4444-8444-444444444444";
    const HOSTED_URL: &str = "https://patch.socket.dev/patch/npm/conv-pnpm-takeover/1.0.0/55555555-5555-4555-8555-555555555555/44444444-4444-4444-8444-444444444444/conv-pnpm-takeover-1.0.0.tgz";
    const PATCHED_SHA512: &str = "sha512-PATCHEDpatchedPATCHEDpatched0123456789==";
    const UPSTREAM_SHA512: &str = "sha512-UPSTREAMupstream==";

    async fn mock_hosted_api(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "packages": [{
                    "purl": CONV_PURL,
                    "patches": [{
                        "uuid": CONV_UUID, "purl": CONV_PURL, "tier": "free",
                        "cveIds": [], "ghsaIds": [], "severity": "high",
                        "title": "conversion fixture"
                    }]
                }],
                "canAccessPaidPatches": false,
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(format!(
                "^/v0/orgs/{ORG}/patches/by-package/.+$"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "patches": [{
                    "uuid": CONV_UUID, "purl": CONV_PURL,
                    "publishedAt": "2024-01-01T00:00:00Z",
                    "description": "x", "license": "MIT", "tier": "free",
                    "vulnerabilities": {}
                }],
                "canAccessPaidPatches": false,
            })))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/package")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": {
                    CONV_UUID: {
                        "status": "granted",
                        "url": HOSTED_URL,
                        "purl": CONV_PURL,
                        "artifacts": [{
                            "kind": "tarball",
                            "url": HOSTED_URL,
                            "integrity": { "sha512": PATCHED_SHA512 }
                        }],
                        "registryOverride": null
                    }
                }
            })))
            .mount(server)
            .await;
        // `view/{uuid}` — the record the redirect ledger persists (real file
        // hashes, so the ledger record mirrors the manifest the vendor run
        // uses later).
        let before_hash = compute_git_sha256_from_bytes(ORIG_INDEX);
        let after_hash = compute_git_sha256_from_bytes(PATCHED_INDEX);
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/{ORG}/patches/view/{CONV_UUID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "uuid": CONV_UUID,
                "purl": CONV_PURL,
                "publishedAt": "2024-01-01T00:00:00Z",
                "files": {
                    "package/index.js": {
                        "beforeHash": before_hash,
                        "afterHash": after_hash,
                    }
                },
                "vulnerabilities": {},
                "description": "x", "license": "MIT", "tier": "free"
            })))
            .mount(server)
            .await;
    }

    /// The `in_process_redirect_pnpm.rs` project shape: v9 root pnpm lock
    /// resolving the package under `packages:`, plus the installed
    /// node_modules copy (with the real patch-target file, so the later
    /// vendor run can pack the artifact).
    fn write_pnpm_project(root: &Path) {
        std::fs::write(
            root.join("package.json"),
            format!(
                r#"{{ "name": "consumer", "version": "0.0.0", "dependencies": {{ "{CONV_NAME}": "{CONV_VERSION}" }} }}"#
            ),
        )
        .unwrap();
        let pkg = root.join("node_modules").join(CONV_NAME);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            format!(r#"{{ "name": "{CONV_NAME}", "version": "{CONV_VERSION}" }}"#),
        )
        .unwrap();
        std::fs::write(pkg.join("index.js"), ORIG_INDEX).unwrap();
        std::fs::write(
            root.join("pnpm-lock.yaml"),
            format!(
                "lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      {CONV_NAME}:
        specifier: {CONV_VERSION}
        version: {CONV_VERSION}

packages:
  {CONV_NAME}@{CONV_VERSION}:
    resolution: {{integrity: {UPSTREAM_SHA512}}}

snapshots:
  {CONV_NAME}@{CONV_VERSION}: {{}}
"
            ),
        )
        .unwrap();
    }

    /// `--mode hosted` args against the wiremock API (the
    /// `in_process_redirect_pnpm.rs` shape).
    fn hosted_args(cwd: &Path, api_url: String) -> ScanArgs {
        ScanArgs {
            socket_yml: Default::default(),
            paths: Vec::new(),
            packages: Vec::new(),
            common: GlobalArgs {
                cwd: cwd.to_path_buf(),
                org: Some(ORG.to_string()),
                api_token: Some("fake".to_string()),
                api_url: Some(api_url),
                json: true,
                yes: true,
                ..GlobalArgs::default()
            },
            batch_size: Some(100),
            prune: false,
            sync: false,
            mode: Some(ScanMode::Hosted),
            all_releases: false,
            vex: Default::default(),
            rollout: Default::default(),
        }
    }

    /// The manifest + staged blob the vendor run needs (vendor is driven
    /// offline; hosted mode wrote no manifest — the ledger is its store).
    fn seed_manifest_and_blob(root: &Path) {
        let before_hash = compute_git_sha256_from_bytes(ORIG_INDEX);
        let after_hash = compute_git_sha256_from_bytes(PATCHED_INDEX);
        let manifest = json!({
            "patches": {
                CONV_PURL: {
                    "uuid": CONV_UUID,
                    "exportedAt": "2026-01-01T00:00:00Z",
                    "files": {
                        "package/index.js": {
                            "beforeHash": before_hash,
                            "afterHash": after_hash
                        }
                    },
                    "vulnerabilities": {},
                    "description": "conversion fixture",
                    "license": "MIT",
                    "tier": "free"
                }
            }
        });
        let socket = root.join(".socket");
        std::fs::create_dir_all(socket.join("blobs")).unwrap();
        let mut bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        bytes.push(b'\n');
        std::fs::write(socket.join("manifest.json"), &bytes).unwrap();
        std::fs::write(socket.join("blobs").join(after_hash), PATCHED_INDEX).unwrap();
    }

    /// The hosted URLs above live on this origin: only
    /// `https://patch.socket.dev` and the configured patch-server origin
    /// count as hosted, so every post-scan run passes it.
    const PATCH_ORIGIN: &str = "https://patch.socket.dev";

    /// `vendor` over the hosted pin: an eject. Its patch set is the
    /// lockfile's hosted pins (the staged manifest is not its input), so it
    /// fetches each pinned record from `server`'s API (`view/{uuid}`, see
    /// [`mock_hosted_api`]) and downloads the prebuilt artifact from a
    /// fixture service; online against `registry` for the upstream restore.
    fn vendor_eject_cli(
        root: &Path,
        server: &MockServer,
        registry: &str,
        extra: &[&str],
    ) -> (i32, Value) {
        let fixture = prebuilt_common::Server::project(root);
        let uri = server.uri();
        let mut args = vec![
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--vendor-url",
            fixture.uri.as_str(),
        ];
        args.extend_from_slice(extra);
        vendor_online_cli(root, registry, PATCH_ORIGIN, &args)
    }

    /// The npm registry's version document for the fixture package, as the
    /// v5 upstream restore reads it (`SOCKET_NPM_REGISTRY`): it hands back
    /// the pristine integrity the fixture lock started with.
    async fn mock_registry(server: &MockServer) -> String {
        let registry = format!("{}/registry", server.uri());
        Mock::given(method("GET"))
            .and(path(format!("/registry/{CONV_NAME}/{CONV_VERSION}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": CONV_NAME,
                "version": CONV_VERSION,
                "dist": {
                    "tarball": format!(
                        "https://registry.npmjs.org/{CONV_NAME}/-/{CONV_NAME}-{CONV_VERSION}.tgz"
                    ),
                    "integrity": UPSTREAM_SHA512
                }
            })))
            .mount(server)
            .await;
        registry
    }

    /// Hosted → vendored on a pnpm project, v5: the hosted run writes ONLY
    /// the lock (no ledger); `vendor` over the hosted pin ejects it,
    /// restoring the upstream registry entry first, so the vendor ledger records the PRISTINE registry fragment as the
    /// original; a re-vendor is a quiet no-op; `vendor --revert`
    /// byte-restores the registry lock — never the hosted splice.
    #[tokio::test]
    #[serial]
    async fn hosted_then_vendor_takeover_restores_upstream_and_round_trips() {
        let server = MockServer::start().await;
        mock_hosted_api(&server).await;
        let registry = mock_registry(&server).await;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pnpm_project(root);
        let pristine_lock = std::fs::read(root.join("pnpm-lock.yaml")).unwrap();

        // 1. Hosted redirect: the lock's resolution is spliced to the hosted
        //    tarball; no ledger is written.
        let code = scan_run(hosted_args(root, server.uri())).await;
        assert_eq!(code, 0, "scan --mode hosted must succeed");
        let hosted_lock_text = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
        assert!(
            hosted_lock_text.contains(&format!("tarball: {HOSTED_URL}")),
            "hosted splice missing:\n{hosted_lock_text}"
        );
        let ledger_path = root.join(".socket/vendor/redirect-state.json");
        assert!(!ledger_path.exists(), "hosted mode writes no ledger");

        // 2. Vendor over the hosted lock (staged blob, online only for the
        //    registry lookup of the restore).
        seed_manifest_and_blob(root);
        let (code, env1) = vendor_eject_cli(root, &server, &registry, &[]);
        assert_eq!(
            code, 0,
            "vendor over the hosted lock must succeed: {env1:#}"
        );
        find_event(&env1, "applied", None);

        let vendored_lock_text = std::fs::read_to_string(root.join("pnpm-lock.yaml")).unwrap();
        assert!(
            !vendored_lock_text.contains(HOSTED_URL),
            "the hosted splice must be gone from the vendored lock:\n{vendored_lock_text}"
        );
        assert!(
            vendored_lock_text.contains(".socket/vendor/"),
            "the vendored wiring must be present:\n{vendored_lock_text}"
        );
        assert!(!ledger_path.exists(), "still no hosted ledger");

        // The vendor ledger's wiring `original` embeds the PRISTINE registry
        // fragment the restore produced — never the grant-tokenized hosted
        // splice.
        let state: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap(),
        )
        .unwrap();
        let wiring = state["entries"][CONV_PURL]["wiring"].to_string();
        assert!(
            wiring.contains(UPSTREAM_SHA512),
            "vendor wiring must embed the pristine registry original: {state:#}"
        );
        assert!(
            !wiring.contains(HOSTED_URL),
            "vendor wiring must NOT record the hosted fragment: {state:#}"
        );

        // 3. Re-vendor: an `already_vendored` no-op with NO takeover event —
        //    the lock no longer pins anything hosted.
        let (code, env2) = vendor_eject_cli(root, &server, &registry, &[]);
        assert_eq!(code, 0, "re-vendor must succeed: {env2:#}");
        find_event(&env2, "skipped", Some("already_vendored"));
        assert!(
            events(&env2)
                .iter()
                .all(|e| e["errorCode"] != "vendor_takeover_reverted_redirect"),
            "nothing hosted is left to take over: {env2:#}"
        );

        // 4. `vendor --revert` restores the REGISTRY lock byte-exactly.
        let (code, renv) = vendor_cli(root, &["--revert"]);
        assert_eq!(code, 0, "revert must succeed: {renv:#}");
        assert_eq!(
            std::fs::read(root.join("pnpm-lock.yaml")).unwrap(),
            pristine_lock,
            "revert must byte-restore the pristine registry lock"
        );
    }

    /// Offline, neither the hosted pin's record nor its upstream entry can
    /// be fetched: the eject is REFUSED before anything is read or written
    /// (`offline_eject_unavailable`) and the hosted lock stays exactly as
    /// found.
    #[tokio::test]
    #[serial]
    async fn offline_vendor_over_hosted_pin_is_refused() {
        let server = MockServer::start().await;
        mock_hosted_api(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_pnpm_project(root);
        assert_eq!(scan_run(hosted_args(root, server.uri())).await, 0);
        let hosted_lock = std::fs::read(root.join("pnpm-lock.yaml")).unwrap();

        seed_manifest_and_blob(root);
        let (code, env) = vendor_cli(root, &["--offline", "--patch-server-url", PATCH_ORIGIN]);
        assert_eq!(code, 1, "{env:#}");
        assert_eq!(
            env["error"]["code"], "offline_eject_unavailable",
            "the eject needs the pinned record from the API: {env:#}"
        );
        assert_eq!(
            std::fs::read(root.join("pnpm-lock.yaml")).unwrap(),
            hosted_lock,
            "a refused takeover writes nothing"
        );
        assert!(!root.join(".socket/vendor/state.json").exists());
    }
    /// package-lock.json twin of [`write_pnpm_project`]: a lockfileVersion 3
    /// lock resolving the package from the registry.
    fn write_package_lock_project(root: &Path) {
        std::fs::write(
            root.join("package.json"),
            format!(
                r#"{{ "name": "consumer", "version": "0.0.0", "dependencies": {{ "{CONV_NAME}": "{CONV_VERSION}" }} }}"#
            ),
        )
        .unwrap();
        let pkg = root.join("node_modules").join(CONV_NAME);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            format!(r#"{{ "name": "{CONV_NAME}", "version": "{CONV_VERSION}" }}"#),
        )
        .unwrap();
        std::fs::write(pkg.join("index.js"), ORIG_INDEX).unwrap();
        let lock = json!({
            "name": "consumer", "version": "0.0.0", "lockfileVersion": 3, "requires": true,
            "packages": {
                "": { "name": "consumer", "version": "0.0.0", "dependencies": { CONV_NAME: CONV_VERSION } },
                format!("node_modules/{CONV_NAME}"): {
                    "version": CONV_VERSION,
                    "resolved": format!("https://registry.npmjs.org/{CONV_NAME}/-/{CONV_NAME}-{CONV_VERSION}.tgz"),
                    "integrity": UPSTREAM_SHA512,
                }
            }
        });
        let mut bytes = serde_json::to_vec_pretty(&lock).unwrap();
        bytes.push(b'\n');
        std::fs::write(root.join("package-lock.json"), bytes).unwrap();
    }

    /// Hosted → vendored takeover on a package-lock project: the hosted run
    /// auto-configures `allow-remote=all` in a NEW `.npmrc` (npm >= 12
    /// refuses the hosted tarball otherwise); the vendor takeover restores
    /// the last hosted pin to its upstream registry entry and, in the same transaction, deletes
    /// the `.npmrc` it created — vendored `file:` specs never need it (npm
    /// gates them by `allow-file`, default `all`; a refusing value is the
    /// `vendor_npm_allow_file` advisory, #969).
    #[tokio::test]
    #[serial]
    async fn hosted_then_vendor_takeover_removes_the_npmrc_allow_remote_config() {
        let server = MockServer::start().await;
        mock_hosted_api(&server).await;
        let registry = mock_registry(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_package_lock_project(root);

        let code = scan_run(hosted_args(root, server.uri())).await;
        assert_eq!(code, 0, "scan --mode hosted must succeed");
        assert!(std::fs::read_to_string(root.join("package-lock.json"))
            .unwrap()
            .contains(HOSTED_URL));
        assert_eq!(
            std::fs::read_to_string(root.join(".npmrc")).unwrap(),
            "allow-remote=all\n",
            "the hosted run auto-configures npm 12's allow-remote"
        );

        seed_manifest_and_blob(root);
        let (code, env) = vendor_eject_cli(root, &server, &registry, &[]);
        assert_eq!(code, 0, "vendor over the hosted lock must succeed: {env:#}");
        find_event(&env, "applied", None);
        assert!(
            !root.join(".npmrc").exists(),
            "the takeover must remove the .npmrc the hosted run created: {env:#}"
        );
        let lock = std::fs::read_to_string(root.join("package-lock.json")).unwrap();
        assert!(
            !lock.contains(HOSTED_URL) && lock.contains(".socket/vendor/"),
            "{lock}"
        );
        assert!(
            !root.join(".socket/vendor/redirect-state.json").exists(),
            "no hosted ledger exists at any point"
        );
    }

    /// #1595: npm 12 matches a version-pinned `allowScripts` approval only
    /// against a registry tarball URL, so once vendoring rewires the lock
    /// to the `file:` tarball the approved install script stops running.
    /// The vendored run still vendors, leaves package.json untouched and
    /// records `vendor_npm_allow_scripts`; a name-only approval (which npm
    /// still honors) records nothing.
    #[tokio::test]
    #[serial]
    async fn vendor_package_lock_warns_when_pinned_allow_scripts_approval_is_lost() {
        let server = MockServer::start().await;
        let registry = mock_registry(&server).await;
        for (policy, expect_warning) in [
            (json!({ format!("{CONV_NAME}@{CONV_VERSION}"): true }), true),
            (
                json!({ format!("{CONV_NAME}@{CONV_VERSION}"): true, CONV_NAME: true }),
                false,
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            write_package_lock_project(root);
            let package_json = json!({
                "name": "consumer",
                "version": "0.0.0",
                "dependencies": { CONV_NAME: CONV_VERSION },
                "allowScripts": policy,
            })
            .to_string();
            std::fs::write(root.join("package.json"), &package_json).unwrap();
            let lock_path = root.join("package-lock.json");
            let mut lock: Value =
                serde_json::from_slice(&std::fs::read(&lock_path).unwrap()).unwrap();
            lock["packages"][format!("node_modules/{CONV_NAME}")]["hasInstallScript"] = true.into();
            std::fs::write(&lock_path, serde_json::to_vec_pretty(&lock).unwrap()).unwrap();

            seed_manifest_and_blob(root);
            let (code, env) = vendor_online_cli(root, &registry, PATCH_ORIGIN, &[]);
            assert_eq!(code, 0, "vendoring still succeeds: {env:#}");
            find_event(&env, "applied", None);
            let warned = events(&env)
                .iter()
                .find(|e| e["errorCode"] == "vendor_npm_allow_scripts");
            if expect_warning {
                let warned =
                    warned.unwrap_or_else(|| panic!("expected vendor_npm_allow_scripts: {env:#}"));
                assert_eq!(warned["action"], "skipped", "{env:#}");
                let text = warned.to_string();
                assert!(
                    text.contains(&format!("{CONV_NAME}@{CONV_VERSION}"))
                        && text.contains("vendored `file:` tarball"),
                    "{text}"
                );
            } else {
                assert!(
                    warned.is_none(),
                    "a name-only approval still matches: {env:#}"
                );
            }
            assert_eq!(
                std::fs::read_to_string(root.join("package.json")).unwrap(),
                package_json,
                "the user's allowScripts policy is never rewritten"
            );
        }
    }

    /// [`write_package_lock_project`] plus a parent package `bund` that
    /// BUNDLES the same `name@version` (`inBundle: true`): the hosted run
    /// rewires only the hoisted entry (`redirect_npm_bundled_instance_skipped`).
    fn write_package_lock_project_with_bundled_copy(root: &Path) {
        write_package_lock_project(root);
        let path = root.join("package-lock.json");
        let mut lock: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let packages = lock["packages"].as_object_mut().unwrap();
        packages.insert(
            "node_modules/bund".to_string(),
            json!({ "version": "1.0.0", "resolved": "file:bund-1.0.0.tgz", "dependencies": { CONV_NAME: CONV_VERSION }, "bundleDependencies": [CONV_NAME] }),
        );
        packages.insert(
            format!("node_modules/bund/node_modules/{CONV_NAME}"),
            json!({
                "version": CONV_VERSION,
                "resolved": format!("https://registry.npmjs.org/{CONV_NAME}/-/{CONV_NAME}-{CONV_VERSION}.tgz"),
                "integrity": UPSTREAM_SHA512,
                "inBundle": true
            }),
        );
        let mut bytes = serde_json::to_vec_pretty(&lock).unwrap();
        bytes.push(b'\n');
        std::fs::write(&path, bytes).unwrap();
    }

    /// [`write_package_lock_project`] plus a parent package `@bh/sw` that
    /// ships its own npm-shrinkwrap.json (`hasShrinkwrap: true`) with a
    /// nested copy of the same `name@version`: npm 7–11 install that copy
    /// from the parent's shrinkwrap, so the hosted run rewires only the
    /// hoisted entry (`redirect_npm_shrinkwrapped_instance_skipped`, #753).
    fn write_package_lock_project_with_shrinkwrapped_copy(root: &Path) {
        write_package_lock_project(root);
        let path = root.join("package-lock.json");
        let mut lock: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let packages = lock["packages"].as_object_mut().unwrap();
        packages.insert(
            "node_modules/@bh/sw".to_string(),
            json!({
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/@bh/sw/-/sw-1.0.0.tgz",
                "integrity": "sha512-sw==",
                "hasShrinkwrap": true,
                "dependencies": { CONV_NAME: CONV_VERSION }
            }),
        );
        packages.insert(
            format!("node_modules/@bh/sw/node_modules/{CONV_NAME}"),
            json!({
                "version": CONV_VERSION,
                "resolved": format!("https://registry.npmjs.org/{CONV_NAME}/-/{CONV_NAME}-{CONV_VERSION}.tgz"),
                "integrity": UPSTREAM_SHA512
            }),
        );
        let mut bytes = serde_json::to_vec_pretty(&lock).unwrap();
        bytes.push(b'\n');
        std::fs::write(&path, bytes).unwrap();
    }

    /// REGRESSION (#828): a hosted pin beside a BUNDLED copy of the same
    /// `name@version` is withheld from VEX (the bundled copy stays
    /// unpatched), but it is still the hosted run's own wiring of one
    /// package version. `rollback` must restore it (it refused it as
    /// `patched_ref_unattributable`, remedy "re-run scan --mode hosted", a
    /// loop) and delete the `.npmrc` the hosted run created.
    #[tokio::test]
    #[serial]
    async fn hosted_pin_beside_a_bundled_copy_rolls_back_to_upstream() {
        hosted_pin_beside_an_unreachable_copy_rolls_back(
            write_package_lock_project_with_bundled_copy,
        )
        .await;
    }

    /// REGRESSION (#828 over #753): the same for a copy beneath a
    /// `hasShrinkwrap` package — discovery dropped the hoisted pin outright
    /// instead of shadowing it, so rollback refused it as
    /// `hosted_wiring_contested`.
    #[tokio::test]
    #[serial]
    async fn hosted_pin_beside_a_shrinkwrapped_copy_rolls_back_to_upstream() {
        hosted_pin_beside_an_unreachable_copy_rolls_back(
            write_package_lock_project_with_shrinkwrapped_copy,
        )
        .await;
    }

    async fn hosted_pin_beside_an_unreachable_copy_rolls_back(write: fn(&Path)) {
        let server = MockServer::start().await;
        mock_hosted_api(&server).await;
        let registry = mock_registry(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root);
        let pristine_lock = std::fs::read_to_string(root.join("package-lock.json")).unwrap();

        assert_eq!(scan_run(hosted_args(root, server.uri())).await, 0);
        assert!(std::fs::read_to_string(root.join("package-lock.json"))
            .unwrap()
            .contains(HOSTED_URL));
        assert!(root.join(".npmrc").exists());

        let env_pairs = online_env(&registry, PATCH_ORIGIN);
        let env_pairs: Vec<(&str, &str)> =
            env_pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (code, stdout, stderr) = run_cli(
            root,
            &[
                "rollback",
                "--json",
                "--yes",
                "--cwd",
                root.to_str().unwrap(),
            ],
            &env_pairs,
        );
        assert_eq!(code, 0, "rollback: {stdout}\n{stderr}");
        let lock = std::fs::read_to_string(root.join("package-lock.json")).unwrap();
        let lock: Value = serde_json::from_str(&lock).unwrap();
        let pristine: Value = serde_json::from_str(&pristine_lock).unwrap();
        assert_eq!(lock, pristine, "rollback restores the upstream lock");
        assert!(
            !root.join(".npmrc").exists(),
            "the hosted run's allow-remote .npmrc goes with the last hosted pin"
        );
    }

    /// REGRESSION (#828): the hosted → vendored takeover over a hosted pin
    /// beside a bundled copy restores the upstream entry first, exactly as
    /// without the bundled copy: the pin is ejected, the `.npmrc` deleted, the vendor ledger's original the REGISTRY entry
    /// (it recorded the grant-tokenized hosted URL), and `vendor --revert`
    /// lands on upstream, never back on hosted.
    #[tokio::test]
    #[serial]
    async fn hosted_pin_beside_a_bundled_copy_is_restored_by_the_vendor_takeover() {
        hosted_pin_beside_an_unreachable_copy_is_restored_by_the_takeover(
            write_package_lock_project_with_bundled_copy,
        )
        .await;
    }

    /// REGRESSION (#828 over #753): the same takeover beside a copy beneath
    /// a `hasShrinkwrap` package.
    #[tokio::test]
    #[serial]
    async fn hosted_pin_beside_a_shrinkwrapped_copy_is_restored_by_the_vendor_takeover() {
        hosted_pin_beside_an_unreachable_copy_is_restored_by_the_takeover(
            write_package_lock_project_with_shrinkwrapped_copy,
        )
        .await;
    }

    async fn hosted_pin_beside_an_unreachable_copy_is_restored_by_the_takeover(write: fn(&Path)) {
        let server = MockServer::start().await;
        mock_hosted_api(&server).await;
        let registry = mock_registry(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root);

        assert_eq!(scan_run(hosted_args(root, server.uri())).await, 0);
        assert!(std::fs::read_to_string(root.join("package-lock.json"))
            .unwrap()
            .contains(HOSTED_URL));

        seed_manifest_and_blob(root);
        let (code, env) = vendor_eject_cli(root, &server, &registry, &[]);
        assert_eq!(code, 0, "vendor over the hosted lock must succeed: {env:#}");
        find_event(&env, "applied", None);
        assert!(
            !root.join(".npmrc").exists(),
            "the takeover must remove the .npmrc the hosted run created: {env:#}"
        );
        let state = std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap();
        assert!(
            !state.contains("patch.socket.dev"),
            "the ledger original is the registry entry, not the hosted pin: {state}"
        );

        let (code, env) = vendor_online_cli(root, &registry, PATCH_ORIGIN, &["--revert"]);
        assert_eq!(code, 0, "vendor --revert: {env:#}");
        let lock = std::fs::read_to_string(root.join("package-lock.json")).unwrap();
        assert!(
            !lock.contains(HOSTED_URL) && !lock.contains(".socket/vendor/"),
            "vendor --revert lands on upstream: {lock}"
        );
        assert!(!root.join(".npmrc").exists());
    }

    /// Hosted → vendored in a git project whose `.gitignore` matches the
    /// vendor ledger (#1638): both the eject (no manifest) and the
    /// manifest-driven takeover refuse `vendor_ledger_gitignored` before
    /// restoring anything, so the project stays hosted.
    #[tokio::test]
    #[serial]
    async fn hosted_then_vendor_with_a_gitignored_ledger_keeps_the_hosted_wiring() {
        if socket_patch_core::utils::process::resolve_tool("git").is_none() {
            return;
        }
        for with_manifest in [false, true] {
            let server = MockServer::start().await;
            mock_hosted_api(&server).await;
            let registry = mock_registry(&server).await;
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            write_package_lock_project(root);
            assert!(super::git_project_ignoring(
                root,
                "node_modules/\nstate.json\n"
            ));
            assert_eq!(scan_run(hosted_args(root, server.uri())).await, 0);
            let hosted_lock = std::fs::read(root.join("package-lock.json")).unwrap();
            let hosted_npmrc = std::fs::read(root.join(".npmrc")).unwrap();
            assert!(String::from_utf8_lossy(&hosted_lock).contains(HOSTED_URL));

            if with_manifest {
                seed_manifest_and_blob(root);
            }
            let (code, env) = vendor_online_cli(root, &registry, PATCH_ORIGIN, &[]);
            assert_eq!(code, 1, "with_manifest={with_manifest}: {env:#}");
            assert_eq!(env["error"]["code"], "vendor_ledger_gitignored", "{env:#}");
            assert_eq!(
                std::fs::read(root.join("package-lock.json")).unwrap(),
                hosted_lock,
                "the hosted lock must be untouched"
            );
            assert_eq!(
                std::fs::read(root.join(".npmrc")).unwrap(),
                hosted_npmrc,
                "the hosted .npmrc must be untouched"
            );
            assert!(!root.join(".socket/vendor").exists(), "{env:#}");
        }
    }

    /// Hosted → vendored in a git project that ignores `.socket/` (#831):
    /// hosted mode writes nothing there, so the rule is common. The
    /// gitignore refusal comes BEFORE the takeover restores the upstream
    /// entry, so the hosted patch stays wired instead of the package ending
    /// up patched in neither mode.
    #[tokio::test]
    #[serial]
    async fn hosted_then_vendor_under_a_gitignored_socket_dir_keeps_the_hosted_wiring() {
        if socket_patch_core::utils::process::resolve_tool("git").is_none() {
            return;
        }
        let server = MockServer::start().await;
        mock_hosted_api(&server).await;
        let registry = mock_registry(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_package_lock_project(root);
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        std::fs::write(root.join(".gitignore"), "node_modules/\n.socket/\n").unwrap();
        assert_eq!(scan_run(hosted_args(root, server.uri())).await, 0);
        let hosted_lock = std::fs::read(root.join("package-lock.json")).unwrap();
        let hosted_npmrc = std::fs::read(root.join(".npmrc")).unwrap();
        assert!(String::from_utf8_lossy(&hosted_lock).contains(HOSTED_URL));

        seed_manifest_and_blob(root);
        let (code, env) = vendor_eject_cli(root, &server, &registry, &[]);
        assert_eq!(code, 1, "{env:#}");
        find_event(&env, "failed", Some("vendor_artifact_gitignored"));
        assert!(
            events(&env)
                .iter()
                .all(|e| e["errorCode"] != "vendor_takeover_reverted_redirect"),
            "the takeover must not run before the refusal: {env:#}"
        );
        assert_eq!(
            std::fs::read(root.join("package-lock.json")).unwrap(),
            hosted_lock,
            "the hosted lock must be untouched"
        );
        assert_eq!(
            std::fs::read(root.join(".npmrc")).unwrap(),
            hosted_npmrc,
            "the hosted .npmrc must be untouched"
        );
        assert!(
            !root.join(".socket/vendor/npm").exists(),
            "nothing is staged"
        );
    }

    /// Hosted → vendored over a linked `.socket/vendor/npm` (#664): the
    /// refusal comes BEFORE the takeover restores the upstream entry, so
    /// the hosted patch stays wired (lock and `.npmrc` byte-identical) and
    /// nothing is written into the link's target.
    #[cfg(unix)]
    #[tokio::test]
    #[serial]
    async fn hosted_then_vendor_over_a_linked_vendor_dir_keeps_the_hosted_wiring() {
        let server = MockServer::start().await;
        mock_hosted_api(&server).await;
        let registry = mock_registry(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = &tmp.path().join("project");
        std::fs::create_dir_all(root).unwrap();
        write_package_lock_project(root);
        assert_eq!(scan_run(hosted_args(root, server.uri())).await, 0);
        let hosted_lock = std::fs::read(root.join("package-lock.json")).unwrap();
        let hosted_npmrc = std::fs::read(root.join(".npmrc")).unwrap();
        assert!(String::from_utf8_lossy(&hosted_lock).contains(HOSTED_URL));

        seed_manifest_and_blob(root);
        let shared = tmp.path().join("shared-npm");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir_all(root.join(".socket/vendor")).unwrap();
        std::os::unix::fs::symlink(&shared, root.join(".socket/vendor/npm")).unwrap();

        let (code, env) = vendor_eject_cli(root, &server, &registry, &[]);
        assert_eq!(code, 1, "{env:#}");
        find_event(&env, "failed", Some("vendor_dir_symlink_unsupported"));
        assert!(
            events(&env)
                .iter()
                .all(|e| e["errorCode"] != "vendor_takeover_reverted_redirect"),
            "the takeover must not run before the refusal: {env:#}"
        );
        assert_eq!(
            std::fs::read(root.join("package-lock.json")).unwrap(),
            hosted_lock,
            "the hosted lock must be untouched"
        );
        assert_eq!(
            std::fs::read(root.join(".npmrc")).unwrap(),
            hosted_npmrc,
            "the hosted .npmrc must be untouched"
        );
        assert_eq!(
            std::fs::read_dir(&shared).unwrap().count(),
            0,
            "nothing is written through the link"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────
// 12. drift-skipped revert keeps artifacts + ledger (residual #131)
// ─────────────────────────────────────────────────────────────────────

/// `vendor --revert` when EVERY recorded lock entry has drifted (a hosted
/// overlay or a registry re-resolve since vendoring — anything failing the
/// uuid-dir ownership gate): the backend leaves the lock alone, so the
/// orchestrator must ALSO keep the artifact dir and the state.json entry,
/// and account for it honestly — a COUNTED `Skipped` (`vendor_revert_kept`),
/// never a `Removed`. Undoing the drift and re-running `--revert` then
/// completes the revert fully. Deleting the artifact dir or pruning the
/// ledger entry here would destroy the only pre-vendor originals a later
/// restore (or the redirect ledger's recorded `original` fragments) could
/// use.
#[tokio::test]
async fn revert_after_drift_keeps_artifact_and_ledger_then_completes() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let vendored_lock = fx.lock_bytes();

    // Third-party drift: the lock was re-resolved behind our back (same
    // ownership-gate outcome as a hosted patch.socket.dev overlay). The
    // drifted value must be neither ours nor the recorded pre-vendor
    // original — a lock already back at the original is CONVERGED, and the
    // revert completes instead of keeping (see
    // `revert_completes_when_lock_already_matches_the_original`).
    let mut drifted: Value = serde_json::from_slice(&vendored_lock).unwrap();
    drifted["packages"]["node_modules/left-pad"]["resolved"] =
        Value::String("https://example.com/their-fork.tgz".to_string());
    let mut drifted_lock = serde_json::to_vec_pretty(&drifted).unwrap();
    drifted_lock.push(b'\n');
    std::fs::write(fx.lock_path(), &drifted_lock).unwrap();

    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(
        code, 0,
        "a drift-skip keep is a warning, not an error: {env:#}"
    );
    let kept = find_event(&env, "skipped", Some("vendor_revert_kept"));
    assert_eq!(kept["purl"], PURL, "{env:#}");
    assert_eq!(
        env["summary"]["skipped"], 1,
        "the keep must be COUNTED (one genuine skip, advisory warnings \
         excluded): {env:#}"
    );
    assert_eq!(
        env["summary"]["removed"], 0,
        "nothing was removed, so nothing may be counted removed: {env:#}"
    );
    assert!(
        events(&env).iter().all(|e| e["action"] != "removed"),
        "no Removed event for a kept entry: {env:#}"
    );

    // Artifacts + ledger survive; the drifted lock is left alone.
    assert!(fx.tgz_path().is_file(), "artifact tarball must be kept");
    assert!(fx.marker_path().is_file(), "vendor marker must be kept");
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert!(
        state["entries"][PURL].is_object(),
        "ledger entry must be kept: {state:#}"
    );
    assert_eq!(fx.lock_bytes(), drifted_lock, "drifted lock left alone");

    // Undo the drift → the same command now completes the revert.
    std::fs::write(fx.lock_path(), &vendored_lock).unwrap();
    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(env["summary"]["removed"], 1, "{env:#}");
    assert_eq!(
        fx.lock_bytes(),
        fx.original_lock,
        "lock restored byte-for-byte"
    );
    assert!(
        !fx.vendor_dir().exists(),
        ".socket/vendor fully pruned once the revert completes"
    );
}

/// The reconcile path (patch dropped from the manifest) runs the same
/// backend revert: a drifted entry must be kept — ledger entry retained,
/// counted `Skipped`, nothing removed — instead of silently pruning the
/// ledger and artifacts out from under the drifted lock.
#[tokio::test]
async fn reconcile_keeps_drifted_entry() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);

    // Drop the patch from the manifest AND drift the lock (to a value that
    // is neither ours nor the recorded pre-vendor original — genuine
    // third-party drift).
    std::fs::write(fx.manifest_path(), b"{\"patches\": {}}\n").unwrap();
    let mut drifted: Value = serde_json::from_slice(&fx.lock_bytes()).unwrap();
    drifted["packages"]["node_modules/left-pad"]["resolved"] =
        Value::String("https://example.com/their-fork.tgz".to_string());
    let mut drifted_lock = serde_json::to_vec_pretty(&drifted).unwrap();
    drifted_lock.push(b'\n');
    std::fs::write(fx.lock_path(), &drifted_lock).unwrap();

    let (code, env) = vendor_cli(fx.root(), &[]);
    assert_eq!(code, 0, "reconcile keep must exit 0: {env:#}");
    let kept = find_event(&env, "skipped", Some("vendor_revert_kept"));
    assert_eq!(kept["purl"], PURL, "{env:#}");
    assert_eq!(env["summary"]["removed"], 0, "{env:#}");
    assert!(
        !events(&env)
            .iter()
            .any(|e| e["errorCode"] == "vendor_reconciled"),
        "a kept entry must not be reported reconciled: {env:#}"
    );
    assert!(fx.tgz_path().is_file(), "artifact must be kept");
    let state: Value = serde_json::from_slice(&std::fs::read(fx.state_path()).unwrap()).unwrap();
    assert!(
        state["entries"][PURL].is_object(),
        "ledger entry must be kept: {state:#}"
    );
    assert_eq!(fx.lock_bytes(), drifted_lock, "drifted lock left alone");
}

/// KEEP-GATE LIVENESS: a lock whose entry already equals the recorded
/// pre-vendor original is CONVERGED, not drifted — the user (or an earlier
/// partial revert) already restored it, e.g. via `git checkout`. The revert
/// must complete fully — artifacts removed, ledger pruned, counted
/// `Removed` — never keep the entry with "undo the drift" advice that can
/// never be satisfied.
#[tokio::test]
async fn revert_completes_when_lock_already_matches_the_original() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);

    // The user restored the pre-vendor lock by hand (git checkout).
    std::fs::write(fx.lock_path(), &fx.original_lock).unwrap();

    let (code, env) = vendor_cli(fx.root(), &["--revert"]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(
        env["summary"]["removed"], 1,
        "the converged revert completes: {env:#}"
    );
    assert_eq!(
        env["summary"]["skipped"], 0,
        "nothing was kept, so nothing may be counted skipped: {env:#}"
    );
    assert!(
        events(&env)
            .iter()
            .all(|e| e["errorCode"] != "vendor_revert_kept"
                && e["errorCode"] != "vendor_lock_entry_drifted"),
        "an already-restored entry is converged, not drifted: {env:#}"
    );
    assert_eq!(fx.lock_bytes(), fx.original_lock, "lock stays restored");
    assert!(
        !fx.vendor_dir().exists(),
        ".socket/vendor fully pruned once the revert converges"
    );
    let state_gone = !fx.state_path().exists()
        || serde_json::from_slice::<Value>(&std::fs::read(fx.state_path()).unwrap())
            .map(|s| !s["entries"][PURL].is_object())
            .unwrap_or(true);
    assert!(state_gone, "ledger entry pruned once the revert converges");
}

/// REGRESSION (#725): `vendor --check` is the CI gate for vendored wiring,
/// but it only audited the committed tarball, so after `npm install`
/// re-resolved the lock to the registry it still printed "committed
/// artifact and wiring verified" and exited 0 while `vex` refused the same
/// checkout (`vendor_unwired`). It must fail the unwired entry.
#[tokio::test]
async fn vendor_check_fails_when_lock_no_longer_wires_artifact() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0, "vendor");
    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 0, "{env:#}");
    find_event(&env, "verified", Some("vendor_check_ok"));

    // The lock re-resolved to the registry; the artifact is untouched.
    std::fs::write(fx.lock_path(), &fx.original_lock).unwrap();
    assert!(fx.tgz_path().is_file());
    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 1, "{env:#}");
    let event = find_event(&env, "failed", Some("vendor_check_failed"));
    assert!(
        event["reason"]
            .as_str()
            .is_some_and(|r| r.contains("wiring")),
        "{env:#}"
    );
}

/// REGRESSION (#1467): a missing or changed committed artifact failed
/// `vendor --check` with the Rust Debug text of the health state
/// (`Missing`, `Corrupt { reason: "vendor_sha256_mismatch" }`): no path,
/// no remedy. The reason must name the artifact and point at `repair`;
/// restoring the committed bytes turns the check green again.
#[tokio::test]
async fn vendor_check_names_damaged_artifact_and_repair_remedy() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0, "vendor");
    let rel = fx
        .tgz_path()
        .strip_prefix(fx.root())
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
    let good = std::fs::read(fx.tgz_path()).unwrap();

    let mut changed = good.clone();
    changed.extend_from_slice(b"drift");
    std::fs::write(fx.tgz_path(), &changed).unwrap();
    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 1, "{env:#}");
    let event = find_event(&env, "failed", Some("vendor_check_failed"));
    assert_eq!(
        event["reason"],
        format!(
            "committed artifact {rel} does not match the sha256 in the vendor ledger \
             (vendor_sha256_mismatch); run `socket-patch repair` to restore it, then commit it"
        ),
        "{env:#}"
    );

    std::fs::remove_file(fx.tgz_path()).unwrap();
    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 1, "{env:#}");
    let event = find_event(&env, "failed", Some("vendor_check_failed"));
    assert_eq!(
        event["reason"],
        format!(
            "committed artifact {rel} is missing (vendor_artifact_missing); run \
             `socket-patch repair` to restore it, then commit it"
        ),
        "{env:#}"
    );

    std::fs::write(fx.tgz_path(), &good).unwrap();
    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 0, "{env:#}");
    find_event(&env, "verified", Some("vendor_check_ok"));
}

/// REGRESSION (#969): npm >= 11.14 refuses a vendored `file:` tarball
/// (EALLOWFILE) under a project `allow-file=none`, so every install of the
/// lock fails — but `vendor --check` verified it. It must fail the entry,
/// name the setting and the remedy, and pass again once it is lifted.
#[tokio::test]
async fn vendor_check_fails_when_npm_allow_file_refuses_the_tarball() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0, "vendor");
    std::fs::write(fx.root().join(".npmrc"), "allow-file=none\n").unwrap();

    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 1, "{env:#}");
    let event = find_event(&env, "failed", Some("vendor_check_failed"));
    let reason = event["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("EALLOWFILE") && reason.contains("`allow-file=none`"),
        "{env:#}"
    );
    assert!(reason.contains("npm ci --allow-file=all"), "{env:#}");

    std::fs::write(fx.root().join(".npmrc"), "allow-file=all\n").unwrap();
    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 0, "{env:#}");
    find_event(&env, "verified", Some("vendor_check_ok"));
}

/// REGRESSION (#900, `npm uninstall` trigger): once the dependency leaves
/// the lock, `vendor --check` said "no lockfile or config references …,
/// so a fresh install gets the unpatched package; re-run `socket-patch
/// vendor`", but a fresh install gets no package at all and `vendor` is a
/// no-op. It must say the dependency was removed and point at the command
/// that reverts the entry (`scan --prune`, as `scan`'s own hint does).
#[tokio::test]
async fn vendor_check_names_removed_dependency_and_prune_remedy() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0, "vendor");

    // `npm uninstall left-pad`: the lock no longer has the package at all.
    let mut lock = serde_json::to_vec_pretty(&json!({
        "name": "fixture",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": true,
        "packages": { "": { "name": "fixture", "version": "1.0.0" } }
    }))
    .unwrap();
    lock.push(b'\n');
    std::fs::write(fx.lock_path(), &lock).unwrap();

    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 1, "{env:#}");
    let event = find_event(&env, "failed", Some("vendor_check_failed"));
    let reason = event["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("dependency removed"), "{env:#}");
    assert!(
        reason.contains("socket-patch scan --mode vendored --prune"),
        "{env:#}"
    );
    assert!(
        !reason.contains("re-run `socket-patch vendor`")
            && !reason.contains("gets the unpatched package"),
        "no no-op remedy, no false claim: {env:#}"
    );
}

/// REGRESSION (#900): a second npm-family lock resolving the same version
/// from the registry contests the vendored wiring. `vendor --check` must
/// fail (an install from that lock is unpatched) but name the contesting
/// lock, not claim that no lockfile references the artifact and send the
/// user to `socket-patch vendor`, which changes nothing.
#[tokio::test]
async fn vendor_check_names_contesting_lock() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0, "vendor");
    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 0, "{env:#}");

    std::fs::write(
        fx.root().join("yarn.lock"),
        format!(
            "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\
             # yarn lockfile v1\n\n\n\
             left-pad@^1.3.0:\n  version \"1.3.0\"\n  resolved \"{REG_RESOLVED}\"\n  \
             integrity {REG_INTEGRITY}\n"
        ),
    )
    .unwrap();

    let (code, env) = vendor_cli(fx.root(), &["--check"]);
    assert_eq!(code, 1, "an install from yarn.lock is unpatched: {env:#}");
    let event = find_event(&env, "failed", Some("vendor_check_failed"));
    let reason = event["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("wiring contested"), "{env:#}");
    assert!(
        reason.contains("package-lock.json") && reason.contains("yarn.lock"),
        "names both locks: {env:#}"
    );
    assert!(
        !reason.contains("no lockfile or config references")
            && !reason.contains("re-run `socket-patch vendor`"),
        "no false claim, no no-op remedy: {env:#}"
    );
}

/// Manifest-less VEX over the committed state of an in-process npm
/// `vendor` (the in-process twin of `e2e_vendor_npm_build`'s tail): the
/// committed tarball is the evidence, so the checkout attests `(vendored)`
/// with the manifest deleted, with the ledgers deleted too (lockfile
/// discovery + patch API), not `--offline` (`record_unavailable`, zero
/// requests), and not once the lock is reverted (`vendor_unwired`,
/// `--no-verify` too); embedded `apply --vex` / `vendor --vex` agree.
#[tokio::test]
async fn in_process_vendor_state_attests_manifest_less() {
    const GHSA: &str = "GHSA-inpv-vend-npm0";
    let fx = npm_fixture();
    // Give the record a vulnerability so the document has statements.
    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(fx.manifest_path()).unwrap()).unwrap();
    manifest["patches"][PURL]["vulnerabilities"] = json!({ GHSA: {
        "cves": ["CVE-2026-7001"], "summary": "s", "severity": "high", "description": "d"
    }});
    std::fs::write(
        fx.manifest_path(),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0, "vendor");

    let checkout = fx.root().join("checkout");
    npm_e2e_common::fresh_checkout(fx.root(), &checkout, &["package-lock.json"]);
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let api = vex_e2e_common::PatchApi::start(vec![(
                    UUID.to_string(),
                    vex_e2e_common::patch_view(
                        UUID,
                        PURL,
                        &[("package/index.js", &fx.after_hash)],
                        &[(GHSA, &["CVE-2026-7001"])],
                    ),
                )]);
                npm_e2e_common::manifestless_vex_matrix(&npm_e2e_common::ManifestlessCase {
                    label: "in-process vendor".to_string(),
                    project: &checkout,
                    purl: PURL,
                    uuid: UUID,
                    marker: vex_e2e_common::Marker::Vendored,
                    vulns: &[(GHSA, &["CVE-2026-7001"])],
                    api: &api,
                    patch_server_url: None,
                    registry_locks: vec![("package-lock.json", fx.original_lock.clone())],
                    embedded: &[
                        vex_e2e_common::VexVia::Apply,
                        vex_e2e_common::VexVia::Vendor,
                    ],
                });
            })
            .join()
            .expect("manifest-less VEX tail panicked");
    });
}

// ─────────────────────────────────────────────────────────────────────
// 13. repair restores the npm `<uuid>/` metadata (#1581)
// ─────────────────────────────────────────────────────────────────────

const UUID_GITIGNORE: &str =
    "!*\n**/node_modules/*/node_modules/\n**/node_modules/@*/*/node_modules/\n";
const UUID_GITATTRIBUTES: &str = "* -text -filter -ident -working-tree-encoding\n";

fn uuid_dir(fx: &NpmFixture) -> PathBuf {
    fx.root().join(format!(".socket/vendor/npm/{UUID}"))
}

/// `git init` the fixture; `false` when git is not installed.
fn git_init(root: &Path) -> bool {
    if socket_patch_core::utils::process::resolve_tool("git").is_none() {
        return false;
    }
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    true
}

fn git_stdout(root: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn repair_cli(cwd: &Path) -> (i32, Value) {
    let (code, stdout, stderr) = run_cli(
        cwd,
        &["repair", "--json", "--cwd", cwd.to_str().unwrap()],
        &[],
    );
    let env: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("repair --json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    (code, env)
}

/// #1581: a project vendored before #1541 keeps the legacy `* -text`
/// `<uuid>/.gitattributes`, so a repository `*.tgz filter=lfs` rule still
/// applies to the tarball. `repair` must upgrade it, both when the
/// artifact is healthy and when it redownloads an LFS pointer, or the
/// repaired tarball goes back into LFS on the next commit.
#[tokio::test]
async fn repair_upgrades_a_legacy_uuid_gitattributes() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let has_git = git_init(fx.root());
    std::fs::write(
        fx.root().join(".gitattributes"),
        "*.tgz filter=lfs diff=lfs merge=lfs -text\n",
    )
    .unwrap();
    let attrs = uuid_dir(&fx).join(".gitattributes");
    let tarball = std::fs::read(fx.tgz_path()).unwrap();

    // Healthy artifact.
    std::fs::write(&attrs, "* -text\n").unwrap();
    let (code, env) = repair_cli(fx.root());
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(std::fs::read_to_string(&attrs).unwrap(), UUID_GITATTRIBUTES);

    // The tarball checked out as an LFS pointer (no smudge).
    std::fs::write(&attrs, "* -text\n").unwrap();
    std::fs::write(
        fx.tgz_path(),
        "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n",
    )
    .unwrap();
    let (code, env) = repair_cli(fx.root());
    assert_eq!(code, 0, "{env:#}");
    find_event(&env, "rebuilt", None);
    assert_eq!(std::fs::read(fx.tgz_path()).unwrap(), tarball);
    assert_eq!(std::fs::read_to_string(&attrs).unwrap(), UUID_GITATTRIBUTES);
    if has_git {
        assert_eq!(
            git_stdout(fx.root(), &["check-attr", "filter", "--", &rel_tgz()]),
            format!("{}: filter: unset\n", rel_tgz()),
            "the repository's LFS rule must not reach the vendored tarball"
        );
    }
}

/// #1581 (second symptom): when the whole `<uuid>/` dir is lost, `repair`
/// redownloaded only the tarball. Without its `<uuid>/.gitignore` (`!*`) a
/// stock Node.gitignore `*.tgz` rule ignores it, so "commit it" committed
/// nothing and every fresh clone failed.
#[tokio::test]
async fn repair_of_a_lost_uuid_dir_restores_its_gitignore_and_gitattributes() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    let has_git = git_init(fx.root());
    std::fs::write(fx.root().join(".gitignore"), "node_modules/\n*.tgz\n").unwrap();
    let tarball = std::fs::read(fx.tgz_path()).unwrap();
    std::fs::remove_dir_all(uuid_dir(&fx)).unwrap();

    let (code, env) = repair_cli(fx.root());
    assert_eq!(code, 0, "{env:#}");
    find_event(&env, "rebuilt", None);
    assert_eq!(std::fs::read(fx.tgz_path()).unwrap(), tarball);
    assert_eq!(
        std::fs::read_to_string(uuid_dir(&fx).join(".gitignore")).unwrap(),
        UUID_GITIGNORE
    );
    assert_eq!(
        std::fs::read_to_string(uuid_dir(&fx).join(".gitattributes")).unwrap(),
        UUID_GITATTRIBUTES
    );
    if has_git {
        assert_eq!(
            git_stdout(fx.root(), &["check-ignore", "--no-index", &rel_tgz()]),
            "",
            "git must commit the redownloaded tarball"
        );
    }
}

/// #1581: a rule the `<uuid>/.gitignore` cannot override (`.socket/`) still
/// ignores the redownloaded tarball. `repair` must say so with the same
/// `vendor_artifact_gitignored` code `vendor` refuses with, not report a
/// repair that the next commit drops.
#[tokio::test]
async fn repair_of_a_lost_uuid_dir_under_an_ignored_socket_dir_fails() {
    let fx = npm_fixture();
    assert_eq!(vendor_run(vendor_args(fx.root())).await, 0);
    if !git_init(fx.root()) {
        return;
    }
    std::fs::write(fx.root().join(".gitignore"), "node_modules/\n.socket/\n").unwrap();
    std::fs::remove_dir_all(uuid_dir(&fx)).unwrap();

    let (code, env) = repair_cli(fx.root());
    assert_eq!(code, 1, "{env:#}");
    let failed = find_event(&env, "failed", Some("vendor_artifact_gitignored"));
    assert_eq!(failed["purl"], PURL, "{env:#}");

    // The artifact is now healthy on disk, but git still drops it: the
    // next run must not go green with nothing fixed.
    let (code, env) = repair_cli(fx.root());
    assert_eq!(code, 1, "{env:#}");
    find_event(&env, "failed", Some("vendor_artifact_gitignored"));
}
