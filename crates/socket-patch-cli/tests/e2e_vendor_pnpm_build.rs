//! Real-pnpm capstone e2e for `socket-patch vendor` — the committability
//! proof for the pnpm (lockfileVersions 9.0 and 13.0) flavor.
//!
//! Drives the REAL `corepack pnpm@10` (and pnpm@9 / pnpm@11 when fetchable —
//! all three emit byte-identical single-document 9.0 locks, spike P1/P2 +
//! matrix leg vendor-pnpm11):
//!   1. `pnpm install` of left-pad@1.3.0 into a tempdir (private `--store-dir`).
//!   2. Hand-stage a `.socket/` manifest + blob from the ACTUAL installed
//!      bytes (a marker comment prepended to `index.js`).
//!   3. `socket-patch vendor --json --offline` — assert the deterministic
//!      tarball lands at `.socket/vendor/npm/<uuid>/…`, the root package.json
//!      gains `pnpm.overrides`, a `pnpm-workspace.yaml` is created carrying
//!      the same `overrides:` (where pnpm >= 11 reads them) plus a root-only
//!      `packages:` list, and pnpm-lock.yaml carries the file: resolution
//!      (spike P1: importer specifier+version rewritten, packages entry
//!      rekeyed with the recomputed integrity).
//!   4. **Fresh-checkout proof**: copy ONLY the committable files
//!      (package.json + pnpm-lock.yaml + .socket/) to a new dir, an EMPTY
//!      `--store-dir`, and run the spike's strictest invocation
//!      `pnpm install --frozen-lockfile --offline` — the patched bytes MUST
//!      be what pnpm installs (P4).
//!   5. Idempotency: re-running vendor leaves both files byte-identical.
//!   6. **Revert proof**: `vendor --revert` restores package.json AND
//!      pnpm-lock.yaml byte-for-byte and removes `.socket/vendor/`.
//!
//! LOCAL capstone (not behind docker-e2e): skips with a `println` + return
//! when `corepack pnpm@10` is unavailable or the fixture install cannot reach
//! the registry; every assertion after that is HARD.
//!
//! `pnpm_get_uuid_vendored_fresh_checkout_frozen_offline` is the get-driven
//! twin (v3.6): the SAME capstone with the record arriving over a mocked API
//! `view/{uuid}` (real hashes + inline blobContent) via `get <uuid> --mode
//! vendored --vendor-source build` instead of a hand-staged `.socket/` +
//! `vendor` — the vendor ledger (detached entry) + vendor artifacts, NO
//! manifest and NO blobs — ending at the
//! fresh-checkout install proof (idempotency/revert stay the `vendor` front
//! door's own contract).
//!
//! Below the capstone: the LEGACY grammars — pnpm 7 (`lockfileVersion: 5.4`)
//! and pnpm 8 (`'6.0'`), wired by the pnpm-legacy backend. HERMETIC legs
//! (no corepack, no network, always run) prove the splice reproduces the
//! pnpm-captured end state byte-for-byte, is idempotent, and reverts
//! byte-identical; gated `pnpm7_real_*`/`pnpm8_real_*` legs run the full
//! lifecycle against the real pinned pnpm, including the SAME-PATH
//! frozen+offline empty-store proof and the MOVED-CHECKOUT `--offline`
//! proof (pnpm <= 8 absolutizes file: override specifiers, so frozen
//! installs are path-bound — the moved-checkout frozen FAILURE is asserted
//! as the documented limitation).
//!
//! `pnpm_pinned_matrix_vendored_lifecycle_and_manifestless_vex` is the
//! required pnpm-compatibility.yml leg (one exact pnpm per job, pnpm 1-13):
//! the modern capstone (both drivers) on pnpm >= 9, the legacy lifecycle on
//! 7 / 8, and the byte-untouched refusal on 1-6. Measured spelling quirks
//! it pins: pnpm 7.0-7.17 keep a `file:` override specifier relative and
//! 9.0.0-9.0.4 absolutize it, so `--frozen-lockfile` refuses the wiring on
//! exactly those releases (a plain install still lands the vendored bytes).
//!
//! MANIFEST-LESS VEX: every positive capstone ends in
//! `assert_manifestless_vendored_vex` over its real fresh install — the
//! ledger record, the lockfile alone + the patch API record, `--offline`
//! (`record_unavailable`), embedded `vendor --vex` / `apply --vex`, the
//! wiring reverted with ledger + tarball kept (`vendor_unwired`,
//! `--no-verify` too), and a lock-only revert that pnpm itself re-wires.

#[path = "common/mod.rs"]
mod common;
use common::git_sha256;

#[path = "prebuilt_common/mod.rs"]
mod prebuilt_common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use sha2::Digest;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use common::cache_env;
use common::hermetic;
#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;
use vex_e2e_common::{
    assert_absent, assert_attested, assert_not_attested, installed_pnpm_pre_10_5, patch_view,
    run_vex, strip_ledgers, strip_manifest, Marker, PatchApi, VexRun, VexVia,
};

const ORG: &str = "test-org";
const UUID: &str = "1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab";
const MARKER: &str = "/* SOCKET-PATCHED */\n";
const DEP: &str = "left-pad";
const DEP_VERSION: &str = "1.3.0";
/// Pinned pnpm majors via corepack — @10 is required, @9 and @11 are run too
/// when fetchable (the spike proved @9/@10 emit byte-identical 9.0 locks; the
/// matrix proved @11 (11.22.0) does as well — single-document, same grammar).
const PNPM_PRIMARY: &str = "pnpm@10";
const PNPM_SECONDARY: &str = "pnpm@9";
const PNPM_TERTIARY: &str = "pnpm@11";

// ── self-contained helpers ────────────────────────────────────────────

/// The binary under test; the pinned-matrix workflow runs a prebuilt copy
/// (`SOCKET_PATCH_PNPM_E2E_SOCKET_BIN`, shared with the hosted suite).
fn socket_bin() -> PathBuf {
    std::env::var_os("SOCKET_PATCH_PNPM_E2E_SOCKET_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_socket-patch")))
}

/// Set by the pinned-matrix workflow: a missing toolchain or a failed
/// fixture install is then a failure, never a skip. Empty = unset, as in the
/// sibling suites (ci.yml's shared e2e step passes '' on other legs).
fn pnpm_required() -> bool {
    std::env::var_os("SOCKET_PATCH_PNPM_E2E_REQUIRED").is_some_and(|v| !v.is_empty())
}

/// `corepack <pm>`, or — in the pinned matrix — the provisioned pnpm
/// executable (`SOCKET_PATCH_PNPM_E2E_BIN`, the hosted suite's contract).
fn pnpm_command(pm: &str) -> Command {
    if let Some(bin) = std::env::var_os("SOCKET_PATCH_PNPM_E2E_BIN") {
        Command::new(bin)
    } else {
        let mut cmd = Command::new("corepack");
        cmd.arg(pm);
        cmd
    }
}

fn pnpm_major(pm: &str) -> Option<u32> {
    pm.strip_prefix("pnpm@")?.split('.').next()?.parse().ok()
}

/// pnpm 7.0.0-7.17.x keep a `file:` override's importer specifier relative
/// (measured 2026-09-22: 7.17.1 refuses the absolutized spelling under
/// `--frozen-lockfile`, 7.18.0 writes and accepts it).
fn keeps_relative_file_overrides(pm: &str) -> bool {
    let Some(v) = pm.strip_prefix("pnpm@") else {
        return false;
    };
    let parts: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
    matches!(parts.as_slice(), [7, minor, _] if *minor <= 17)
}

/// pnpm 11.0.0-11.0.2 write the lock entry of a `file:` tarball without its
/// `tarball` when they resolve it themselves (measured 2026-12-01: 11.0.2
/// drops it, 11.0.3 keeps it, as do 9.0.0-10.34.9 and 12.0.0 on). The lock
/// then names the artifact in its key, importer and override, but a frozen
/// install of it from an empty store asks the registry for the release and
/// fails on the vendored integrity (`ERR_PNPM_TARBALL_INTEGRITY`).
fn drops_file_tarball_on_relock(pm: &str) -> bool {
    let Some(v) = pm.strip_prefix("pnpm@") else {
        return false;
    };
    let parts: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
    matches!(parts.as_slice(), [11, 0, patch] if *patch <= 2)
}

/// pnpm 9.0.0-9.0.4: the last releases that absolutize a `file:` override's
/// importer specifier (measured 2026-09-22: 9.0.4 refuses the relative
/// spelling under `--frozen-lockfile`, 9.0.5 accepts it).
fn absolutizes_file_overrides(pm: &str) -> bool {
    let Some(v) = pm.strip_prefix("pnpm@") else {
        return false;
    };
    let parts: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
    matches!(parts.as_slice(), [9, 0, patch] if *patch <= 4)
}

/// pnpm 8.0.0-8.1.0 refuse their OWN lock for a scoped `file:` tarball
/// override under `--frozen-lockfile` (ERR_PNPM_LOCKFILE_MISSING_DEPENDENCY
/// on the `file:` key they just wrote; measured 2026-10-06: 8.1.0 refuses,
/// 8.1.1 accepts), so no vendored scoped lock can pass there.
fn refuses_own_scoped_file_override(pm: &str) -> bool {
    let Some(v) = pm.strip_prefix("pnpm@") else {
        return false;
    };
    let parts: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
    matches!(parts.as_slice(), [8, 0, _] | [8, 1, 0])
}

fn has_corepack_pm(pm: &str) -> bool {
    // Isolated too: this probe is what actually downloads the package manager
    // the first time, and corepack stores it under `COREPACK_HOME`.
    let probe = tempfile::tempdir().unwrap();
    let mut cmd = pnpm_command(pm);
    cmd.arg("--version")
        .current_dir(probe.path())
        .env("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0");
    cache_env::isolate(&mut cmd);
    let out = cmd.stdin(Stdio::null()).output();
    let ok = out.as_ref().is_ok_and(|o| o.status.success());
    if pnpm_required() {
        assert!(ok, "required pnpm toolchain unavailable: {out:?}");
        if let (Ok(out), Some(want)) = (&out, pm.strip_prefix("pnpm@")) {
            if want.contains('.') {
                assert_eq!(
                    String::from_utf8_lossy(&out.stdout).trim(),
                    want,
                    "the matrix must run the pinned version"
                );
            }
        }
    }
    ok
}

fn corepack(cwd: &Path, pm: &str, args: &[&str]) -> Output {
    // pnpm <= 4 spells the store option `--store`; 1-3 silently ignore
    // `--store-dir` (a warm store would then fake cold-install coverage).
    let legacy_store = pnpm_major(pm).is_some_and(|m| m <= 4);
    let args: Vec<&str> = args
        .iter()
        .map(|a| {
            if legacy_store && *a == "--store-dir" {
                "--store"
            } else {
                *a
            }
        })
        .collect();
    let mut cmd = pnpm_command(pm);
    cmd.args(&args).env("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0");
    hermetic::start_in(&mut cmd, cwd);
    hermetic::scrub_socket_vars(&mut cmd);
    hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv, hermetic::Extra::Pnpm]);
    // After the scrub: it strips ambient `PNPM_*` and `npm_config_*`, which
    // would otherwise take the sandbox values back out again.
    cache_env::isolate(&mut cmd);
    cmd.output().expect("failed to run corepack")
}

fn run_socket(cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let mut cmd = hermetic::command(&socket_bin());
    cmd.current_dir(cwd);
    hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv, hermetic::Extra::Pnpm]);
    let _fixture = prebuilt_common::prepare_command(&mut cmd, cwd, args, &[]);
    let out = cmd.output().expect("failed to run socket-patch binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn stage_patch(proj: &Path, purl: &str, file_key: &str, before: &[u8], after: &[u8]) {
    let socket = proj.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let manifest = serde_json::json!({
        "patches": { purl: {
            "uuid": UUID,
            "exportedAt": "2026-01-01T00:00:00Z",
            "files": { file_key: {
                "beforeHash": git_sha256(before),
                "afterHash": git_sha256(after),
            }},
            "vulnerabilities": { "GHSA-vend-pnpm-real": {
                "cves": ["CVE-2024-88888"],
                "summary": "capstone vex vuln",
                "severity": "high",
                "description": "d",
            }},
            "description": "capstone marker patch",
            "license": "MIT",
            "tier": "free",
        }}
    });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(git_sha256(after)), after).unwrap();
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// `view/{uuid}` with the REAL installed-bytes hashes and inline base64
/// `blobContent` (the after bytes), so `get --mode vendored --vendor-source
/// build` stages the patched content entirely from the mock — no blob
/// endpoint, no vendoring service. Metadata mirrors `stage_patch` (same
/// GHSA) so the vex leg attests identically under both drivers.
async fn mock_view(server: &MockServer, purl: &str, before: &[u8], after: &[u8]) {
    let view = serde_json::json!({
        "uuid": UUID,
        "purl": purl,
        "publishedAt": "2026-01-01T00:00:00Z",
        "files": {
            "package/index.js": {
                "beforeHash": git_sha256(before),
                "afterHash": git_sha256(after),
                "blobContent": b64(after),
            }
        },
        "vulnerabilities": { "GHSA-vend-pnpm-real": {
            "cves": ["CVE-2024-88888"],
            "summary": "capstone vex vuln",
            "severity": "high",
            "description": "d",
        }},
        "description": "capstone marker patch",
        "license": "MIT",
        "tier": "free",
    });
    prebuilt_common::mount_view(server, &view, None).await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view.clone()))
        .mount(server)
        .await;
}

/// Which CLI front door drives the vendored engine. Both consume the SAME
/// engine by construction (v3.6): `vendor` reads a hand-staged `.socket/`
/// manifest + blob offline, while `get <uuid> --mode vendored` fetches the
/// record from the (mocked) API — the uuid identifier path is exempt from
/// installed narrowing, so only the view mock is needed — and persists only
/// the vendor ledger (a detached entry embedding the record) + vendor
/// artifacts, with NO manifest and NO blobs.
#[derive(Clone, Copy, PartialEq, Debug)]
enum VendorDriver {
    VendorCli,
    GetUuid,
}

fn parse_envelope(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout)
        .unwrap_or_else(|e| panic!("vendor --json output is not JSON: {e}\nstdout:\n{stdout}"))
}

// ── the capstone ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn pnpm_vendor_fresh_checkout_frozen_offline_install_and_revert() {
    if !has_corepack_pm(PNPM_PRIMARY) {
        println!(
            "SKIP e2e_vendor_pnpm_build: `corepack {PNPM_PRIMARY}` unavailable \
             (corepack not installed or pnpm not fetchable)"
        );
        return;
    }
    run_pnpm_capstone(PNPM_PRIMARY, VendorDriver::VendorCli).await;

    // Cheap bonus coverage: pnpm 9 emits a byte-identical 9.0 lock (spike P1),
    // so run the whole lifecycle again on it when it is fetchable. Never a
    // skip-failure — @10 already carried the hard assertions.
    if has_corepack_pm(PNPM_SECONDARY) {
        eprintln!("--- also exercising {PNPM_SECONDARY} ---");
        run_pnpm_capstone(PNPM_SECONDARY, VendorDriver::VendorCli).await;
    } else {
        eprintln!("note: {PNPM_SECONDARY} not fetchable; ran {PNPM_PRIMARY} only");
    }

    // Ladder top: pnpm 11 (matrix leg vendor-pnpm11, 11.22.0) emits the same
    // single-document 9.0 lock as 10 and its supply-chain verification accepts
    // the vendored file: tarball, so the whole lifecycle carries hard
    // assertions here too. pnpm >= 11 reads `overrides` ONLY from
    // pnpm-workspace.yaml (the package.json `pnpm` table is ignored), which
    // makes the workspace-file assertions inside run_pnpm_capstone the
    // load-bearing wiring surface on this leg — the fresh-checkout
    // frozen+offline install below would resolve the unpatched registry
    // tarball without it.
    if has_corepack_pm(PNPM_TERTIARY) {
        eprintln!("--- also exercising {PNPM_TERTIARY} ---");
        run_pnpm_capstone(PNPM_TERTIARY, VendorDriver::VendorCli).await;
    } else {
        eprintln!("note: {PNPM_TERTIARY} not fetchable; skipped");
    }
}

/// get-driven twin (v3.6): `get <uuid> --mode vendored` consumes the SAME
/// vendor engine as `vendor` (scan's save-only download + vendor step), so
/// the committable set it lands must survive the identical fresh-checkout
/// `--frozen-lockfile --offline` proof. The record arrives over a mocked API
/// `view/{uuid}` instead of a hand-staged `.socket/`, and NO blobs may be
/// persisted. Ends at the install proof — the idempotency/revert half stays
/// the `vendor` front door's contract (the capstone above).
#[tokio::test(flavor = "multi_thread")]
async fn pnpm_get_uuid_vendored_fresh_checkout_frozen_offline() {
    if !has_corepack_pm(PNPM_PRIMARY) {
        println!(
            "SKIP e2e_vendor_pnpm_build (get twin): `corepack {PNPM_PRIMARY}` unavailable \
             (corepack not installed or pnpm not fetchable)"
        );
        return;
    }
    run_pnpm_capstone(PNPM_PRIMARY, VendorDriver::GetUuid).await;
}

async fn run_pnpm_capstone(pm: &str, driver: VendorDriver) {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    // Author package.json in the SAME shape pnpm's vendor edit reserializes
    // (serde_json pretty, 2-space, trailing newline) so the vendor→revert
    // round trip is byte-identical (pnpm — unlike yarn berry — does not
    // rewrite package.json on install).
    let pkg_doc = serde_json::json!({
        "name": "pnpm-capstone",
        "version": "0.0.0",
        "private": true,
        "dependencies": { DEP: DEP_VERSION },
    });
    std::fs::write(
        proj.join("package.json"),
        format!("{}\n", serde_json::to_string_pretty(&pkg_doc).unwrap()),
    )
    .unwrap();

    // 1. REAL fixture: pnpm install (network allowed here, private store).
    let store = tmp.path().join("pnpm-store");
    let install = corepack(
        &proj,
        pm,
        &["install", "--store-dir", store.to_str().unwrap()],
    );
    if !install.status.success() {
        assert!(
            !pnpm_required(),
            "required {pm} fixture install failed: {install:?}"
        );
        println!(
            "SKIP e2e_vendor_pnpm_build ({pm}): fixture `pnpm install` failed (registry \
             unreachable?):\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        return;
    }

    let installed_index = proj.join("node_modules").join(DEP).join("index.js");
    let orig = std::fs::read(&installed_index).expect("installed index.js");
    assert!(
        !orig.starts_with(MARKER.as_bytes()),
        "pristine install must not carry the marker"
    );
    let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
    let purl = format!("pkg:npm/{DEP}@{DEP_VERSION}");

    let lock_path = proj.join("pnpm-lock.yaml");
    let pkg_path = proj.join("package.json");
    let lock_before = std::fs::read(&lock_path).expect("pnpm-lock.yaml after pnpm install");
    let pkg_before = std::fs::read(&pkg_path).expect("package.json");
    let lock_before_str = String::from_utf8(lock_before.clone()).unwrap();
    assert!(
        lock_before_str.contains("lockfileVersion: '9.0'")
            || lock_before_str.contains("\"lockfileVersion\": \"13.0\""),
        "fixture must be a modern pnpm lock:\n{lock_before_str}"
    );

    // 3. Vendor — via the driver's front door (same engine by construction).
    let (code, stdout, stderr, server) = match driver {
        VendorDriver::VendorCli => {
            stage_patch(&proj, &purl, "package/index.js", &orig, &patched);
            let (code, stdout, stderr) = run_socket(
                &proj,
                &[
                    "vendor",
                    "--json",
                    "--offline",
                    "--cwd",
                    proj.to_str().unwrap(),
                ],
            );
            (code, stdout, stderr, None)
        }
        VendorDriver::GetUuid => {
            let server = MockServer::start().await;
            mock_view(&server, &purl, &orig, &patched).await;
            let uri = server.uri();
            let (code, stdout, stderr) = run_socket(
                &proj,
                &[
                    "get",
                    UUID,
                    "--mode",
                    "vendored",
                    "--json",
                    "--yes",
                    "--api-url",
                    &uri,
                    "--api-token",
                    "fake",
                    "--org",
                    ORG,
                    "--vendor-source",
                    "service",
                    "--cwd",
                    proj.to_str().unwrap(),
                ],
            );
            (code, stdout, stderr, Some(server))
        }
    };
    assert_eq!(
        code, 0,
        "{driver:?} vendoring failed ({pm}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_envelope(&stdout);
    assert_eq!(env["status"], "success", "envelope: {env}");
    // get merges the vendor engine's events into its own envelope (v5.0);
    // `vendor --json` prints the engine's envelope directly.
    let venv = match driver {
        VendorDriver::VendorCli => env.clone(),
        VendorDriver::GetUuid => {
            assert_eq!(
                env["summary"]["downloaded"], 1,
                "one record downloaded: {env}"
            );
            assert!(
                !env.as_object().unwrap().contains_key("applied"),
                "vendored get drops `applied` (the nested apply never runs): {env}"
            );
            env.clone()
        }
    };
    assert_eq!(
        venv["summary"]["applied"], 1,
        "one package vendored: {venv}"
    );
    assert_eq!(venv["summary"]["failed"], 0, "no failures: {venv}");
    let applied = venv["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "applied" && e["purl"] == purl.as_str())
        .unwrap_or_else(|| panic!("expected an applied event for {purl}: {venv}"));
    assert!(
        applied.get("errorCode").is_none(),
        "clean apply event: {applied}"
    );

    if let Some(server) = &server {
        // Anti-vacuity: the record really came over the mocked API (the
        // vendored flow may hit view more than once — staging re-reads it).
        let view_hits = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path().ends_with(&format!("/patches/view/{UUID}")))
            .count();
        assert!(
            view_hits >= 1,
            "get must fetch the patch record from the mocked view endpoint"
        );
        assert!(
            !proj.join(".socket/manifest.json").exists(),
            "get --mode vendored must NOT write the manifest (the ledger is the record)"
        );
        let state: serde_json::Value = serde_json::from_slice(
            &std::fs::read(proj.join(".socket/vendor/state.json")).expect("vendor ledger missing"),
        )
        .unwrap();
        assert_eq!(
            state["entries"][purl.as_str()]["detached"],
            true,
            "a get --mode vendored entry is detached: {state}"
        );
        assert!(
            !proj.join(".socket/blobs").exists(),
            "get --mode vendored must NOT persist blobs (scan parity: content stays in memory)"
        );
    }

    let tgz_rel = format!(".socket/vendor/npm/{UUID}/{DEP}-{DEP_VERSION}.tgz");
    assert!(
        proj.join(&tgz_rel).is_file(),
        "vendored tarball missing at {tgz_rel}"
    );
    assert!(
        proj.join(format!(
            ".socket/vendor/npm/{UUID}/socket-patch.vendor.json"
        ))
        .is_file(),
        "informational vendor marker missing"
    );
    assert!(
        proj.join(".socket/vendor/state.json").is_file(),
        "vendor ledger missing"
    );

    // Real-toolchain VEX: attest the vendored patch against the vendored
    // tarball (`(vendored)` marker), proving the pnpm install → vendor → vex
    // chain end to end.
    let vex_path = proj.join("out.vex.json");
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vex",
            "--cwd",
            proj.to_str().unwrap(),
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
        ],
    );
    assert_eq!(
        code, 0,
        "vex failed ({pm}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // No install has run since vendoring: the copy the project links is
    // still the upstream one, and vex says so.
    assert!(
        stderr.contains(TREE_OUT_OF_SYNC),
        "{pm}: the installed tree still holds the upstream package:\n{stderr}"
    );
    let vex_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
    let vex_stmts = vex_doc["statements"].as_array().unwrap();
    assert_eq!(
        vex_stmts.len(),
        1,
        "vendored patch must be attested: {vex_doc}"
    );
    assert_eq!(vex_stmts[0]["vulnerability"]["name"], "GHSA-vend-pnpm-real");
    assert_eq!(vex_stmts[0]["products"][0]["subcomponents"][0]["@id"], purl);
    assert!(
        vex_stmts[0]["impact_statement"]
            .as_str()
            .unwrap()
            .contains("(vendored)"),
        "vendored attestation must carry the (vendored) marker: {vex_doc}"
    );

    // package.json gained `pnpm.overrides` with a VERSIONED selector pointing
    // at the vendored tarball (spike P1; pnpm spells the target `file:<root-
    // relative>` with no `./`).
    let pkg_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&pkg_path).unwrap()).unwrap();
    let v13 = lock_before_str.contains("\"lockfileVersion\": \"13.0\"");
    if v13 {
        assert_eq!(std::fs::read(&pkg_path).unwrap(), pkg_before);
    } else {
        assert_eq!(
            pkg_json["pnpm"]["overrides"][format!("{DEP}@{DEP_VERSION}")].as_str(),
            Some(format!("file:{tgz_rel}").as_str()),
            "package.json must gain pnpm.overrides: {pkg_json}"
        );
    }

    // pnpm-lock.yaml carries the file: resolution (overrides section +
    // rekeyed packages entry).
    let lock_after = std::fs::read_to_string(&lock_path).unwrap();
    if v13 {
        assert!(lock_after.contains(&format!("\"{DEP}@{DEP_VERSION}\": \"file:{tgz_rel}\"")));
        assert!(lock_after.contains(&format!("\"{DEP}@file:{tgz_rel}\":")));
        assert!(lock_after.contains(&format!("\"tarball\": \"file:{tgz_rel}\"")));
    } else {
        assert!(
            lock_after.contains(&format!("{DEP}@{DEP_VERSION}: file:{tgz_rel}")),
            "lock `overrides:` must point at the vendored tarball; got:\n{lock_after}"
        );
        assert!(
            lock_after.contains(&format!("{DEP}@file:{tgz_rel}:")),
            "lock packages entry must be rekeyed to the file: tarball; got:\n{lock_after}"
        );
        assert!(
            lock_after.contains(&format!("tarball: file:{tgz_rel}")),
            "lock resolution must carry the file: tarball key; got:\n{lock_after}"
        );
    }
    // The recomputed integrity is OUR tarball's sha512, never the inherited
    // registry one.
    assert!(
        !lock_after.contains(
            "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="
        ),
        "the inherited registry integrity must NOT survive the rewrite:\n{lock_after}"
    );

    // pnpm >= 11 reads `overrides` only from pnpm-workspace.yaml, so vendoring
    // mirrors the same versioned selector there. When the project had none
    // (this fixture), it is CREATED with a root-only `packages:` list — pnpm 9
    // refuses a workspace file whose `packages` field is missing/empty, and
    // `.` cannot glob a stray subtree into the workspace the way `packages/*`
    // could. That makes the committable set install on pnpm 9/10/11 alike.
    // pnpm 9.0–10.4 (as the install recorded it) are the exception: they
    // read package.json, and a root-only workspace breaks their `pnpm add`,
    // so no file is created (#734).
    let ws_path = proj.join("pnpm-workspace.yaml");
    let ws_created = !installed_pnpm_pre_10_5(&proj);
    if ws_created {
        let ws_after =
            std::fs::read_to_string(&ws_path).expect("vendoring must create pnpm-workspace.yaml");
        assert!(
            ws_after.contains(&format!("{DEP}@{DEP_VERSION}: file:{tgz_rel}")),
            "pnpm-workspace.yaml `overrides:` must point at the vendored tarball; got:\n{ws_after}"
        );
        assert!(
            ws_after.contains("packages:") && ws_after.contains("- '.'"),
            "created pnpm-workspace.yaml must carry a root-only packages list; got:\n{ws_after}"
        );
    } else {
        assert!(
            !ws_path.exists(),
            "{pm}: no root-only pnpm-workspace.yaml on pnpm 9.0–10.4"
        );
    }
    eprintln!("VENDOR OK ({pm}, {driver:?})");

    assert_in_place_install_verifies(
        tmp.path(),
        &proj,
        pm,
        &store,
        (pkg_before.as_slice(), lock_before.as_slice()),
        (orig.as_slice(), patched.as_slice()),
    );

    // 4. FRESH-CHECKOUT PROOF: committable files only, EMPTY store,
    //    spike-proven `--frozen-lockfile --offline`.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(&pkg_path, fresh.join("package.json")).unwrap();
    std::fs::copy(&lock_path, fresh.join("pnpm-lock.yaml")).unwrap();
    if ws_created {
        std::fs::copy(&ws_path, fresh.join("pnpm-workspace.yaml")).unwrap();
    }
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));

    let fresh_store = tmp.path().join("fresh-pnpm-store");
    let mut ci = corepack(
        &fresh,
        pm,
        &[
            "install",
            "--frozen-lockfile",
            "--offline",
            "--store-dir",
            fresh_store.to_str().unwrap(),
        ],
    );
    if absolutizes_file_overrides(pm) {
        // pnpm 9.0.0-9.0.4 still absolutize a `file:` override's
        // specifier, like pnpm <= 8, so the frozen check refuses the
        // relative spelling the 9.0 backend writes (fixed in 9.0.5). The
        // committable set still installs the vendored bytes without it.
        assert!(
            !ci.status.success()
                && String::from_utf8_lossy(&ci.stdout).contains("ERR_PNPM_OUTDATED_LOCKFILE"),
            "{pm} was expected to refuse the relative override specifier: {ci:?}"
        );
        ci = corepack(
            &fresh,
            pm,
            &[
                "install",
                "--offline",
                "--no-frozen-lockfile",
                "--store-dir",
                fresh_store.to_str().unwrap(),
            ],
        );
    }
    assert!(
        ci.status.success(),
        "fresh-checkout `pnpm install --frozen-lockfile --offline` must succeed from the \
         vendored tarball ({pm}).\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    let fresh_installed =
        std::fs::read(fresh.join("node_modules").join(DEP).join("index.js")).unwrap();
    assert!(
        fresh_installed.starts_with(MARKER.as_bytes()),
        "pnpm must install the PATCHED bytes from the vendored tarball; got:\n{}",
        String::from_utf8_lossy(&fresh_installed[..fresh_installed.len().min(120)])
    );
    assert_eq!(
        fresh_installed, patched,
        "fresh install must be byte-identical to the patched content"
    );
    eprintln!("FRESH INSTALL OK ({pm}, {driver:?})");

    // Manifest-less VEX over the real fresh install (kept ledger, deleted
    // ledgers, offline, embedded vendor/apply --vex, reverted lock).
    // The fixture had no pnpm-workspace.yaml: vendoring created it (or, on
    // pnpm 9.0–10.4, did not).
    assert_manifestless_vendored_vex(
        &fresh,
        pm,
        &purl,
        &patched,
        &[
            ("pnpm-lock.yaml", Some(lock_before.clone())),
            ("package.json", Some(pkg_before.clone())),
            ("pnpm-workspace.yaml", None),
        ],
        &format!("{pm} {driver:?}"),
    );

    if driver == VendorDriver::GetUuid {
        // The lifecycle's latter half (idempotent re-vendor + revert) is the
        // `vendor` front door's own contract, pinned by the VendorCli legs;
        // the get twin ends at the committability proof.
        return;
    }

    // 5. Idempotency: a re-run exits 0 and leaves ALL THREE files byte-stable.
    let lock_wired = std::fs::read(&lock_path).unwrap();
    let pkg_wired = std::fs::read(&pkg_path).unwrap();
    let ws_wired = std::fs::read(&ws_path).ok();
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "re-vendor failed ({pm}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env2 = parse_envelope(&stdout);
    assert_eq!(env2["summary"]["failed"], 0, "re-run must not fail: {env2}");
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_wired,
        "re-vendor must leave pnpm-lock.yaml byte-identical"
    );
    assert_eq!(
        std::fs::read(&pkg_path).unwrap(),
        pkg_wired,
        "re-vendor must leave package.json byte-identical"
    );
    assert_eq!(
        std::fs::read(&ws_path).ok(),
        ws_wired,
        "re-vendor must leave pnpm-workspace.yaml byte-identical"
    );

    // 6. REVERT PROOF: package.json AND pnpm-lock.yaml restored byte-for-byte,
    //    and the pnpm-workspace.yaml vendoring created is deleted.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "revert failed ({pm}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["status"], "success", "revert envelope: {renv}");
    assert_eq!(renv["summary"]["removed"], 1, "one entry reverted: {renv}");
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_before,
        "revert must restore pnpm-lock.yaml byte-identical to the pre-vendor snapshot"
    );
    assert_eq!(
        std::fs::read(&pkg_path).unwrap(),
        pkg_before,
        "revert must restore package.json byte-identical to the pre-vendor snapshot"
    );
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
    assert!(
        !ws_path.exists(),
        "revert must delete the pnpm-workspace.yaml vendoring created"
    );
    eprintln!("REVERT OK ({pm})");
}

// ── the in-place install ───────────────────────────────────────────────

/// What `vex` says of a vendored package whose installed copy does not
/// hold the artifact's bytes (`vendored_tree_out_of_sync`).
const TREE_OUT_OF_SYNC: &str = "the installed tree does not match its vendored artifact";

/// The install `vendor` asks for, run over a `node_modules` that already
/// holds the upstream package (a developer's checkout, a CI job that
/// restores `node_modules` from a cache). pnpm links the project to the
/// entry of the vendored tarball and keeps the upstream entry in the
/// store with nothing linking to it. `vex` judges the copy the install
/// links: no `vendored_tree_out_of_sync` warning while that copy is
/// patched, and the warning again once it holds the upstream bytes. An
/// independent reading of every link below the checkout
/// (`common/pnpm_links.rs`) agrees that nothing leads into the upstream
/// entry, and a link to it from `vendor/` brings the warning back.
///
/// Runs in `tmp/warm`, a second checkout installed from `before` (the
/// pre-vendor `package.json` and `pnpm-lock.yaml`) and the fixture's
/// `store`, with `proj`'s vendored files copied over it, so `proj` stays
/// as vendoring left it. `bytes` are the upstream and the patched
/// `index.js`.
fn assert_in_place_install_verifies(
    tmp: &Path,
    proj: &Path,
    pm: &str,
    store: &Path,
    before: (&[u8], &[u8]),
    bytes: (&[u8], &[u8]),
) {
    // Not run on Windows yet: this suite has no leg on the Windows CI
    // runner, so the steps below were never tried there. The rule itself
    // runs there (the unit tests of `crawlers::npm_crawler`, and the
    // registry-route legs of `e2e_redirect_pnpm_build`).
    if cfg!(windows) {
        return;
    }
    let (pkg_before, lock_before) = before;
    let (orig, patched) = bytes;
    let warm = tmp.join("warm");
    std::fs::create_dir_all(&warm).unwrap();
    std::fs::write(warm.join("package.json"), pkg_before).unwrap();
    std::fs::write(warm.join("pnpm-lock.yaml"), lock_before).unwrap();
    let install = |flag: Option<&str>, what: &str| {
        let mut args = vec![
            "install",
            "--offline",
            "--store-dir",
            store.to_str().unwrap(),
        ];
        args.extend(flag);
        // This check deliberately inspects stale entries in the project
        // store. The main and fresh installs exercise pnpm 13's default.
        if pnpm_major(pm).is_some_and(|major| major >= 13) {
            args.push("--config.virtual-store-type=project");
        }
        let out = corepack(&warm, pm, &args);
        assert!(
            out.status.success(),
            "{what} failed ({pm}).\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    };
    install(Some("--frozen-lockfile"), "the upstream install");
    let installed = warm.join("node_modules").join(DEP);
    assert_eq!(
        std::fs::read(installed.join("index.js")).unwrap(),
        orig,
        "{pm}: the first install holds the upstream package"
    );

    // Written anew, not copied with their modification times: pnpm 10.0
    // takes files no newer than its last install for unchanged and skips
    // the install ("Already up to date").
    for file in ["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"] {
        if let Ok(bytes) = std::fs::read(proj.join(file)) {
            std::fs::write(warm.join(file), bytes).unwrap();
        }
    }
    common::fs_tree::copy_tree(&proj.join(".socket"), &warm.join(".socket"));
    // pnpm 9.0.0-9.0.4 refuse the vendored lock frozen (see the fresh
    // checkout below), which is how pnpm installs where `CI` is set.
    install(
        absolutizes_file_overrides(pm).then_some("--no-frozen-lockfile"),
        "the in-place install",
    );

    // The project links another entry now, and the upstream one is still
    // in the store: without it this leg would prove nothing.
    let entries = std::fs::canonicalize(warm.join("node_modules/.pnpm")).unwrap();
    let linked = std::fs::canonicalize(&installed).unwrap();
    let linked_entry = linked
        .strip_prefix(&entries)
        .unwrap_or_else(|_| panic!("{pm}: {linked:?} is outside the virtual store"))
        .components()
        .next()
        .unwrap()
        .as_os_str()
        .to_string_lossy()
        .into_owned();
    let upstream_entry = format!("{DEP}@{DEP_VERSION}");
    assert_ne!(
        linked_entry, upstream_entry,
        "{pm}: the in-place install links the vendored tarball's entry"
    );
    let stale = entries
        .join(&upstream_entry)
        .join("node_modules")
        .join(DEP)
        .join("index.js");
    assert_eq!(
        std::fs::read(&stale).ok().as_deref(),
        Some(orig),
        "{pm}: pnpm keeps the upstream entry it no longer links"
    );
    assert_eq!(
        std::fs::read(linked.join("index.js")).unwrap(),
        patched,
        "{pm}: the linked copy is the vendored one"
    );

    let vex_warnings = |what: &str| {
        let vex_path = warm.join("out.vex.json");
        let (code, stdout, stderr) = run_socket(
            &warm,
            &[
                "vex",
                "--cwd",
                warm.to_str().unwrap(),
                "--output",
                vex_path.to_str().unwrap(),
                "--product",
                "pkg:npm/app@1.0.0",
            ],
        );
        assert_eq!(
            code, 0,
            "vex failed, {what} ({pm}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
        assert_eq!(
            doc["statements"].as_array().map(Vec::len),
            Some(1),
            "{what} ({pm}): {doc}"
        );
        stderr
    };
    let stderr = vex_warnings("after the in-place install");
    assert!(
        !stderr.contains(TREE_OUT_OF_SYNC),
        "{pm}: the linked copy is patched, and nothing links the upstream entry:\n{stderr}"
    );
    // An independent reading of every link below the checkout agrees: the
    // upstream entry holds the upstream bytes, and no path from outside
    // the store's entries leads into it.
    let reachable = || common::pnpm_links::reachable_store_entries(&warm, &entries);
    let unpatched =
        common::pnpm_links::store_entries_holding(&entries, DEP, "index.js", |bytes| bytes == orig);
    assert!(
        unpatched.contains(&upstream_entry) && unpatched.is_disjoint(&reachable()),
        "{pm}: {unpatched:?} hold the upstream package, and a link leads into one: {:?}",
        reachable()
    );

    // A link to the upstream entry is a way to load it, in whatever
    // directory it sits: the warning is back until the link is gone.
    let stray = warm.join("vendor/old");
    common::pnpm_links::link_dir(stale.parent().unwrap(), &stray);
    assert!(
        reachable().contains(&upstream_entry),
        "{pm}: the independent reading must find the link: {:?}",
        reachable()
    );
    let stderr = vex_warnings("with a link to the upstream entry");
    assert!(
        stderr.contains(TREE_OUT_OF_SYNC),
        "{pm}: a link in vendor/ loads the upstream entry, so it must warn:\n{stderr}"
    );
    common::pnpm_links::unlink(&stray);
    let stderr = vex_warnings("without the link to the upstream entry");
    assert!(
        !stderr.contains(TREE_OUT_OF_SYNC),
        "{pm}: nothing links the upstream entry any more:\n{stderr}"
    );

    // The linked copy back on the upstream bytes (a new file: pnpm's are
    // hard links into its store).
    std::fs::remove_file(linked.join("index.js")).unwrap();
    std::fs::write(linked.join("index.js"), orig).unwrap();
    let stderr = vex_warnings("with an unpatched linked copy");
    assert!(
        stderr.contains(TREE_OUT_OF_SYNC),
        "{pm}: an unpatched copy the install links must still warn:\n{stderr}"
    );
    eprintln!("IN-PLACE INSTALL OK ({pm})");
}

// ── manifest-less VEX (lockfile discovery) ─────────────────────────────

/// The vulnerability set every vendored fixture's record carries.
const VENDOR_VULNS: &[(&str, &[&str])] = &[("GHSA-vend-pnpm-real", &["CVE-2024-88888"])];

/// Run `f` on a scoped OS thread outside any tokio runtime: [`PatchApi`]
/// owns its own runtime, which can be neither started nor dropped from
/// inside an async context. A panic in `f` fails the test unchanged.
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        s.spawn(f)
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
    })
}

/// Manifest-less VEX over `fresh`, a checkout the REAL pnpm installed from
/// the vendored wiring (committed `pnpm-lock.yaml` + `.socket/vendor/`).
/// Proves, in order:
///
/// 1. `.socket/manifest.json` deleted: the vendor ledger's embedded record
///    + the hash-verified committed tarball attest `(vendored)`;
/// 2. the ledgers deleted too: the lockfile reference alone, with the
///    record fetched from the patch API, still attests;
/// 3. `--offline` with no ledgers: `record_unavailable`, zero API traffic;
/// 4. embedded `vendor --vex` and `apply --vex` over the manifest- and
///    ledger-less checkout attest too (`status: noManifest`), touching no
///    wiring;
/// 5. the wiring reverted to the registry resolution (`pristine`: every
///    file vendoring edited, with its pre-vendor bytes — `None` = the file
///    did not exist) while the ledger AND the tarball stay: NOT attested
///    (`vendor_unwired`), `--no-verify` too;
/// 6. ONLY the lock reverted, the `overrides` (package.json /
///    pnpm-workspace.yaml) kept: still attested. That is what pnpm does
///    with such a checkout — `--frozen-lockfile` refuses it
///    (ERR_PNPM_LOCKFILE_CONFIG_MISMATCH: the overrides no longer match
///    the lock) and a plain install re-applies the overrides and installs
///    the vendored tarball, so no build consumes the registry copy — both
///    halves are re-proven against the real `pm` here. Liveness for a uuid
///    the reverted lock no longer names falls back to the ledger's recorded
///    wiring files, overrides included.
fn assert_manifestless_vendored_vex(
    fresh: &Path,
    pm: &str,
    purl: &str,
    patched: &[u8],
    pristine: &[(&str, Option<Vec<u8>>)],
    tag: &str,
) {
    off_runtime(|| {
        let bin = socket_bin();
        let api = PatchApi::start(vec![(
            UUID.to_string(),
            patch_view(
                UUID,
                purl,
                &[("package/index.js", &git_sha256(patched))],
                VENDOR_VULNS,
            ),
        )]);
        let lock = fresh.join("pnpm-lock.yaml");
        let state = fresh.join(".socket/vendor/state.json");
        let lock_wired = std::fs::read(&lock).expect("fresh checkout lock");
        let pkg_wired = std::fs::read(fresh.join("package.json")).unwrap();
        let (dep, version) = purl
            .strip_prefix("pkg:npm/")
            .and_then(|nv| nv.rsplit_once('@'))
            .expect("an npm purl");
        assert!(
            fresh
                .join(format!(".socket/vendor/npm/{UUID}/{dep}-{version}.tgz"))
                .is_file(),
            "[{tag}] the committed tarball must travel with the checkout"
        );

        // 1. Manifest deleted: the ledger's embedded record.
        strip_manifest(fresh);
        let out = run_vex(&bin, fresh, &VexRun::online(&api));
        assert_eq!(out.code, Some(0), "[{tag}] manifest-less vex: {out}");
        assert_attested(out.doc(), purl, UUID, Marker::Vendored, VENDOR_VULNS);
        eprintln!("VEX-CELL vendored [{tag}] manifest-deleted: attested");

        // 2. Ledgers deleted: lockfile discovery + the API record.
        let state_bytes = std::fs::read(&state).expect("vendor ledger");
        strip_ledgers(fresh);
        let views = api.view_requests(UUID);
        let out = run_vex(&bin, fresh, &VexRun::online(&api));
        assert_eq!(out.code, Some(0), "[{tag}] ledger-less vex: {out}");
        assert_attested(out.doc(), purl, UUID, Marker::Vendored, VENDOR_VULNS);
        assert!(
            api.view_requests(UUID) > views,
            "[{tag}] the record must come from the patch API: {:?}",
            api.requests()
        );
        eprintln!("VEX-CELL vendored [{tag}] ledgers-deleted: attested");

        // 3. Offline, no ledgers: the record is unavailable, zero network.
        let seen = api.request_count();
        let out = run_vex(&bin, fresh, &VexRun::offline());
        assert_eq!(out.code, Some(1), "[{tag}] offline ledger-less vex: {out}");
        assert_not_attested(&out.envelope, purl, "record_unavailable");
        assert_absent(out.doc.as_ref(), purl);
        assert_eq!(api.request_count(), seen, "[{tag}] --offline hit the API");
        eprintln!("VEX-CELL vendored [{tag}] offline: record_unavailable");

        // 4. Embedded, manifest- and ledger-less.
        for via in [VexVia::Vendor, VexVia::Apply] {
            let out = run_vex(&bin, fresh, &VexRun::online(&api).via(via));
            assert_eq!(out.code, Some(0), "[{tag}] {via:?} --vex: {out}");
            assert_eq!(
                out.envelope["status"], "noManifest",
                "[{tag}] {via:?}: {out}"
            );
            assert_attested(out.doc(), purl, UUID, Marker::Vendored, VENDOR_VULNS);
            assert_eq!(std::fs::read(&lock).unwrap(), lock_wired, "[{tag}] {via:?}");
            assert_eq!(
                std::fs::read(fresh.join("package.json")).unwrap(),
                pkg_wired,
                "[{tag}] {via:?} must not touch the wiring"
            );
            assert!(!state.exists(), "[{tag}] {via:?} must not write a ledger");
            eprintln!("VEX-CELL vendored [{tag}] embedded-{via:?}: attested");
        }

        // 5. Wiring reverted to the registry resolution; ledger + tarball
        //    kept.
        std::fs::write(&state, &state_bytes).unwrap();
        let wired: Vec<(PathBuf, Option<Vec<u8>>)> = pristine
            .iter()
            .map(|(rel, _)| (fresh.join(rel), std::fs::read(fresh.join(rel)).ok()))
            .collect();
        let put = |path: &Path, bytes: &Option<Vec<u8>>| match bytes {
            Some(b) => std::fs::write(path, b).unwrap(),
            None => {
                let _ = std::fs::remove_file(path);
            }
        };
        for (rel, bytes) in pristine {
            put(&fresh.join(rel), bytes);
        }
        for no_verify in [false, true] {
            let out = run_vex(
                &bin,
                fresh,
                &VexRun {
                    no_verify,
                    ..VexRun::online(&api)
                },
            );
            assert_ne!(
                out.code,
                Some(0),
                "[{tag}] reverted lock (no_verify={no_verify}): {out}"
            );
            assert_absent(out.doc.as_ref(), purl);
            assert_not_attested(&out.envelope, purl, "vendor_unwired");
            eprintln!("VEX-CELL vendored [{tag}] reverted(no_verify={no_verify}): not attested");
        }
        for (path, bytes) in &wired {
            put(path, bytes);
        }

        // 6. Only the lock reverted; the overrides still name the tarball.
        //    The lock is what an install is checked against and it resolves
        //    the package from the registry again, so nothing is attested
        //    until pnpm has brought the two back in line: a frozen install
        //    refuses the pair, a plain one re-applies the overrides.
        let lock_pristine = pristine
            .iter()
            .find(|(rel, _)| *rel == "pnpm-lock.yaml")
            .and_then(|(_, b)| b.clone())
            .expect("the pristine lock");
        std::fs::write(&lock, &lock_pristine).unwrap();
        let out = run_vex(&bin, fresh, &VexRun::online(&api));
        assert_ne!(out.code, Some(0), "[{tag}] lock-only revert: {out}");
        assert_absent(out.doc.as_ref(), purl);
        assert_not_attested(&out.envelope, purl, "vendor_unwired");
        let store = fresh.with_file_name("store-lock-only-revert");
        let store = store.to_str().unwrap();
        // A new store under an existing node_modules makes pnpm prompt to
        // purge it (which fails without a TTY): install into a clean tree.
        std::fs::remove_dir_all(fresh.join("node_modules")).unwrap();
        let frozen = corepack(
            fresh,
            pm,
            &[
                "install",
                "--frozen-lockfile",
                "--offline",
                "--store-dir",
                store,
            ],
        );
        assert!(
            !frozen.status.success(),
            "[{tag}] a frozen install must refuse a lock the overrides disagree with: {frozen:?}"
        );
        let plain = corepack(
            fresh,
            pm,
            &[
                "install",
                "--offline",
                "--no-frozen-lockfile",
                "--store-dir",
                store,
            ],
        );
        assert!(plain.status.success(), "[{tag}] plain install: {plain:?}");
        assert_eq!(
            std::fs::read(fresh.join("node_modules").join(dep).join("index.js")).unwrap(),
            patched,
            "[{tag}] a plain install must re-apply the overrides (vendored bytes)"
        );
        let relocked = std::fs::read_to_string(&lock).unwrap();
        if drops_file_tarball_on_relock(pm) {
            // This pnpm wrote the entry without its tarball. The installed
            // tree holds the vendored bytes, but the lock no longer says
            // where the package comes from: a frozen install of it from an
            // empty store fails (offline it has no tarball to take, online
            // the registry's fails the vendored integrity). So the lock
            // wires nothing an install is sure to consume, and nothing is
            // attested until the entry is written again.
            assert!(
                !relocked.contains("tarball: file:"),
                "[{tag}] this pnpm is listed as dropping the tarball when it writes the lock:\n\
                 {relocked}"
            );
            // With the patched tree still installed, and without it.
            let not_attested = |state: &str| {
                let out = run_vex(&bin, fresh, &VexRun::online(&api));
                assert_ne!(out.code, Some(0), "[{tag}] relocked, {state}: {out}");
                assert_absent(out.doc.as_ref(), purl);
                assert_not_attested(&out.envelope, purl, "vendor_unwired");
            };
            not_attested("the patched tree installed");
            let empty = fresh.with_file_name("store-relocked");
            std::fs::remove_dir_all(fresh.join("node_modules")).unwrap();
            let frozen = corepack(
                fresh,
                pm,
                &[
                    "install",
                    "--frozen-lockfile",
                    "--offline",
                    "--store-dir",
                    empty.to_str().unwrap(),
                ],
            );
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&frozen.stdout),
                String::from_utf8_lossy(&frozen.stderr)
            );
            // Offline pnpm has no tarball to take; online it is the
            // registry's, which fails the vendored integrity.
            assert!(
                !frozen.status.success() && said.contains("TARBALL"),
                "[{tag}] a frozen install of the lock pnpm rewrote must fail for want of the \
                 tarball, from an empty store: {said}"
            );
            not_attested("no tree installed");
            eprintln!(
                "VEX-CELL vendored [{tag}] lock-only-revert(overrides kept): not attested, pnpm \
                 rewrote the lock without the tarball"
            );
        } else {
            // The lock pnpm just rewrote wires the artifact again (pnpm
            // 9 and later write the tarball beside the integrity).
            assert!(
                pnpm_major(pm).is_none_or(|major| major < 9)
                    || relocked.contains("tarball: file:")
                    || relocked.contains("\"tarball\": \"file:"),
                "[{tag}] the lock pnpm rewrote must record the tarball:\n{relocked}"
            );
            let out = run_vex(&bin, fresh, &VexRun::online(&api));
            assert_eq!(out.code, Some(0), "[{tag}] reinstalled: {out}");
            assert_attested(out.doc(), purl, UUID, Marker::Vendored, VENDOR_VULNS);
            eprintln!(
                "VEX-CELL vendored [{tag}] lock-only-revert(overrides kept): attested once \
                 reinstalled"
            );
        }
        std::fs::write(&lock, &lock_wired).unwrap();
    });
    eprintln!("MANIFEST-LESS VENDORED VEX OK ({tag})");
}

// ── pinned-version matrix (pnpm-compatibility.yml) ────────────────────

/// Required CI matrix twin of `e2e_redirect_pnpm_build`'s
/// `pnpm_pinned_matrix_install_verify_revert_and_tamper`: the workflow
/// provisions one exact pnpm (`SOCKET_PATCH_PNPM_E2E_VERSION` +
/// `SOCKET_PATCH_PNPM_E2E_BIN`, with a compatible Node on PATH) and a
/// missing toolchain or failed fixture install is a failure. Per lock era:
///
/// * pnpm >= 9 (lockfileVersion 9.0): the full `vendor` AND `get <uuid>
///   --mode vendored` capstones;
/// * pnpm 7 / 8 (5.4 / 6.0): the legacy lifecycle;
/// * pnpm 1-6 (shrinkwrap 3, lockfile 5.0-5.3): vendored mode refuses the
///   lock byte-untouched, and a manifest-less VEX attests nothing.
///
/// Every positive era ends in the manifest-less VEX cells.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the pinned pnpm matrix toolchain"]
async fn pnpm_pinned_matrix_vendored_lifecycle_and_manifestless_vex() {
    let version = std::env::var("SOCKET_PATCH_PNPM_E2E_VERSION")
        .expect("set SOCKET_PATCH_PNPM_E2E_VERSION to the exact pnpm version");
    let pm = format!("pnpm@{version}");
    assert!(has_corepack_pm(&pm), "pnpm {version} unavailable");
    match pnpm_major(&pm).expect("numeric pnpm major") {
        9.. => {
            run_pnpm_capstone(&pm, VendorDriver::VendorCli).await;
            run_pnpm_capstone(&pm, VendorDriver::GetUuid).await;
        }
        7 => off_runtime(|| {
            run_legacy_capstone(&pm, "lockfileVersion: 5.4", "proj");
            run_legacy_capstone_for(
                &pm,
                "lockfileVersion: 5.4",
                "proj",
                SCOPED_DEP,
                SCOPED_DEP_VERSION,
            );
        }),
        8 => off_runtime(|| {
            run_legacy_capstone(&pm, "lockfileVersion: '6.0'", "proj");
            if refuses_own_scoped_file_override(&pm) {
                println!("SKIP scoped legacy leg ({pm}): pnpm refuses its own scoped file: lock");
                return;
            }
            run_legacy_capstone_for(
                &pm,
                "lockfileVersion: '6.0'",
                "proj",
                SCOPED_DEP,
                SCOPED_DEP_VERSION,
            );
        }),
        _ => off_runtime(|| run_unsupported_lock_refusal(&pm)),
    }
}

/// pnpm 1-6: vendored mode supports lockfileVersion 5.4 / 6.0 / 9.0 only,
/// so `vendor` over a real older lock must refuse without touching the
/// lock or package.json, leave no artifact, and a manifest-less VEX — in
/// either front door — must find nothing to attest and stay offline.
fn run_unsupported_lock_refusal(pm: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let pkg_doc = serde_json::json!({
        "name": "pnpm-refusal-capstone",
        "version": "0.0.0",
        "private": true,
        "dependencies": { DEP: DEP_VERSION },
    });
    std::fs::write(
        proj.join("package.json"),
        format!("{}\n", serde_json::to_string_pretty(&pkg_doc).unwrap()),
    )
    .unwrap();
    let store = tmp.path().join("pnpm-store");
    let install = corepack(
        &proj,
        pm,
        &["install", "--store-dir", store.to_str().unwrap()],
    );
    assert!(
        install.status.success(),
        "required {pm} fixture install failed: {install:?}"
    );
    let lock_name = if proj.join("pnpm-lock.yaml").exists() {
        "pnpm-lock.yaml"
    } else {
        "shrinkwrap.yaml"
    };
    let lock_path = proj.join(lock_name);
    let lock_before = std::fs::read(&lock_path).expect("the fixture install wrote a lock");
    let pkg_before = std::fs::read(proj.join("package.json")).unwrap();
    let orig = std::fs::read(proj.join("node_modules").join(DEP).join("index.js"))
        .expect("installed index.js");
    let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
    let purl = format!("pkg:npm/{DEP}@{DEP_VERSION}");
    stage_patch(&proj, &purl, "package/index.js", &orig, &patched);

    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    let env = parse_envelope(&stdout);
    assert_eq!(
        env["summary"]["applied"], 0,
        "{pm}: an unsupported lock must not vendor (exit {code}).\n{env}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("vendor_lockfile_version_unsupported")
            || stdout.contains("vendor_lockfile_missing"),
        "{pm}: the refusal must name the lockfile: {env}"
    );
    assert_eq!(std::fs::read(&lock_path).unwrap(), lock_before, "{pm} lock");
    assert_eq!(
        std::fs::read(proj.join("package.json")).unwrap(),
        pkg_before,
        "{pm} package.json"
    );
    assert!(
        !proj.join(format!(".socket/vendor/npm/{UUID}")).exists(),
        "{pm}: a refused vendor must leave no artifact"
    );
    eprintln!("VENDOR REFUSED ({pm}, {lock_name})");

    let api = PatchApi::empty();
    strip_manifest(&proj);
    let out = run_vex(&socket_bin(), &proj, &VexRun::online(&api));
    assert_ne!(out.code, Some(0), "{pm}: nothing is wired: {out}");
    assert_absent(out.doc.as_ref(), &purl);
    let out = run_vex(
        &socket_bin(),
        &proj,
        &VexRun::online(&api).via(VexVia::Vendor),
    );
    assert_absent(out.doc.as_ref(), &purl);
    api.assert_no_requests();
    eprintln!("VEX-CELL vendored [{pm}] refused: not attested");
}

// ── pre-9.0 LEGACY lock legs (hermetic splice-shape + gated real-pnpm) ────
//
// pnpm 7 (lockfileVersion 5.4) and pnpm 8 ('6.0') are wired by the
// pnpm-legacy vendor backend. The
// hermetic legs below prove the splice reproduces the captured pnpm-emitted
// shape byte-for-byte with no corepack/network; the `pnpm7_real_*` /
// `pnpm8_real_*` legs run the full lifecycle against the REAL pinned pnpm
// when corepack can fetch it (mirroring the @9/@11 opportunistic pattern —
// @10 stays the primary capstone above).

/// Pinned legacy majors (the exact versions the vendor-legacy spike
/// captured the lock grammars from).
const PNPM_LEGACY_7: &str = "pnpm@7.33.5";
const PNPM_LEGACY_8: &str = "pnpm@8.15.9";

/// Byte-accurate lock captured from a REAL `pnpm@7.33.5 install` of
/// left-pad@1.3.0 (matrix leg vendor-pnpm7): unquoted `lockfileVersion: 5.4`,
/// `specifiers:` section, `/left-pad/1.3.0:` packages key.
const PNPM7_LOCK: &str = "lockfileVersion: 5.4

specifiers:
  left-pad: 1.3.0

dependencies:
  left-pad: 1.3.0

packages:

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()
    dev: false
";

/// Byte-accurate lock captured from a REAL `pnpm@8.15.9 install` of the same
/// fixture (matrix leg vendor-pnpm8): quoted `lockfileVersion: '6.0'`,
/// `settings:` section, `/left-pad@1.3.0:` packages key (the `@` rekeying
/// pnpm 8 introduced).
const PNPM8_LOCK: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  left-pad:
    specifier: 1.3.0
    version: 1.3.0

packages:

  /left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()
    dev: false
";

/// Expected pnpm-7-shaped lock AFTER vendoring, exactly as `pnpm@7.33.5
/// install` itself serialized the same end state (spike p7): `overrides:`
/// at the ROOT_KEYS_ORDER slot, the SPECIFIER absolutized against the
/// project root (pnpm <= 8 absolutizes file: overrides itself — the
/// documented portability caveat), the dep value + rekeyed packages entry
/// relative, `name:`/`version:` spelled out, `deprecated:` dropped.
/// `{ABS}` / `{INT}` are substituted per run.
const PNPM7_AFTER_TEMPLATE: &str = "lockfileVersion: 5.4

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz

specifiers:
  left-pad: file:{ABS}/.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz

dependencies:
  left-pad: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz

packages:

  file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz:
    resolution: {integrity: {INT}, tarball: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz}
    name: left-pad
    version: 1.3.0
    dev: false
";

/// Expected pnpm-8-shaped lock AFTER vendoring (spike p8) — the nested
/// specifier/version grammar, same override/rekey shape.
const PNPM8_AFTER_TEMPLATE: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz

dependencies:
  left-pad:
    specifier: file:{ABS}/.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz
    version: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz

packages:

  file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz:
    resolution: {integrity: {INT}, tarball: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz}
    name: left-pad
    version: 1.3.0
    dev: false
";

#[test]
fn pnpm7_lock_v54_hermetic_splice_idempotency_and_revert() {
    run_legacy_hermetic(PNPM7_LOCK, PNPM7_AFTER_TEMPLATE, "5.4");
}

#[test]
fn pnpm8_lock_v60_hermetic_splice_idempotency_and_revert() {
    run_legacy_hermetic(PNPM8_LOCK, PNPM8_AFTER_TEMPLATE, "6.0");
}

/// #636: two packages vendored into a project with no `pnpm` table and no
/// pnpm-workspace.yaml, then `vendor --revert` (purl order: is-number, the
/// entry that created both, goes first). The lock was already byte-exact;
/// package.json kept `"pnpm": { "overrides": {} }` and the scaffolded
/// workspace file stayed behind. Both must now come back byte-identical.
#[test]
fn pnpm9_two_packages_vendor_revert_removes_created_scaffold() {
    const LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      is-number:
        specifier: 7.0.0
        version: 7.0.0
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  is-number@7.0.0:
    resolution: {integrity: sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==}
    engines: {node: '>=0.12.0'}

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()

snapshots:

  is-number@7.0.0: {}

  left-pad@1.3.0: {}
";
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let orig = b"module.exports = function (x) { return x; };\n".to_vec();
    let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
    let mut patches = serde_json::Map::new();
    for (name, version, uuid) in [
        ("left-pad", "1.3.0", UUID),
        ("is-number", "7.0.0", "2b3c4d5e-6f70-4a1b-8c2d-0123456789ac"),
    ] {
        let dir = proj.join("node_modules").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!("{{\"name\":\"{name}\",\"version\":\"{version}\"}}\n"),
        )
        .unwrap();
        std::fs::write(dir.join("index.js"), &orig).unwrap();
        patches.insert(
            format!("pkg:npm/{name}@{version}"),
            serde_json::json!({
                "uuid": uuid,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": { "package/index.js": {
                    "beforeHash": git_sha256(&orig),
                    "afterHash": git_sha256(&patched),
                }},
                "vulnerabilities": {},
                "description": "two-package scaffold patch",
                "license": "MIT",
                "tier": "free",
            }),
        );
    }
    let socket = proj.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&serde_json::json!({ "patches": patches })).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(git_sha256(&patched)), &patched).unwrap();

    let pkg_before = "{\n  \"name\": \"fx\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \
                      \"dependencies\": {\n    \"left-pad\": \"1.3.0\",\n    \
                      \"is-number\": \"7.0.0\"\n  }\n}\n";
    std::fs::write(proj.join("package.json"), pkg_before).unwrap();
    std::fs::write(proj.join("pnpm-lock.yaml"), LOCK).unwrap();
    let cwd = proj.to_str().unwrap();

    let (code, stdout, stderr) =
        run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
    assert_eq!(code, 0, "vendor.\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let env = parse_envelope(&stdout);
    assert_eq!(
        env["summary"]["applied"], 2,
        "both packages vendored: {env}"
    );
    assert!(
        proj.join("pnpm-workspace.yaml").is_file(),
        "a 9.0 lock mirrors overrides into a scaffolded workspace file"
    );

    let (code, stdout, stderr) = run_socket(
        &proj,
        &["vendor", "--revert", "--json", "--offline", "--cwd", cwd],
    );
    assert_eq!(code, 0, "revert.\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let renv = parse_envelope(&stdout);
    assert_eq!(
        renv["summary"]["removed"], 2,
        "both entries reverted: {renv}"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("package.json")).unwrap(),
        pkg_before,
        "no empty pnpm.overrides left behind"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("pnpm-lock.yaml")).unwrap(),
        LOCK
    );
    assert!(
        !proj.join("pnpm-workspace.yaml").exists(),
        "the scaffolded pnpm-workspace.yaml must be deleted"
    );
    assert!(!proj.join(".socket/vendor").exists());
}

/// The tarball's SRI (`sha512-<base64>`), the integrity spelling pnpm locks
/// record.
fn tarball_integrity(tgz: &Path) -> String {
    use base64::Engine as _;
    use sha2::Sha512;
    let bytes = std::fs::read(tgz).expect("vendored tarball");
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&bytes))
    )
}

/// Hermetic (no corepack, no network) proof that the legacy splice
/// reproduces the pnpm-captured end state byte-for-byte, is idempotent
/// (`skipped`/`already_vendored`, byte-stable), and reverts byte-identical.
/// The absolute-specifier portability caveat must be surfaced as the
/// `vendor_pnpm_legacy_absolute_specifier` run warning, and NO
/// pnpm-workspace.yaml may appear (pnpm <= 8 reads overrides only from
/// package.json).
fn run_legacy_hermetic(lock_text: &str, after_template: &str, version: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let dep_dir = proj.join("node_modules").join(DEP);
    std::fs::create_dir_all(&dep_dir).unwrap();
    std::fs::write(
        dep_dir.join("package.json"),
        format!("{{\"name\":\"{DEP}\",\"version\":\"{DEP_VERSION}\"}}\n"),
    )
    .unwrap();
    let orig = b"module.exports = function leftPad(str) { return str; };\n".to_vec();
    std::fs::write(dep_dir.join("index.js"), &orig).unwrap();
    let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
    let purl = format!("pkg:npm/{DEP}@{DEP_VERSION}");
    stage_patch(&proj, &purl, "package/index.js", &orig, &patched);

    let pkg_doc = serde_json::json!({
        "name": "pnpm-legacy-hermetic",
        "version": "0.0.0",
        "private": true,
        "dependencies": { DEP: DEP_VERSION },
    });
    let pkg_path = proj.join("package.json");
    let lock_path = proj.join("pnpm-lock.yaml");
    std::fs::write(
        &pkg_path,
        format!("{}\n", serde_json::to_string_pretty(&pkg_doc).unwrap()),
    )
    .unwrap();
    std::fs::write(&lock_path, lock_text).unwrap();
    let pkg_before = std::fs::read(&pkg_path).unwrap();
    let lock_before = std::fs::read(&lock_path).unwrap();

    // 1. Vendor: exits 0 and wires both surfaces.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "vendor must wire a {version} lock.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_envelope(&stdout);
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["summary"]["applied"], 1, "one package vendored: {env}");
    assert_eq!(env["summary"]["failed"], 0, "no failures: {env}");
    // The path-bound frozen-install caveat is machine-readable (vendor
    // warnings surface as non-counting skipped events carrying the code).
    assert!(
        env["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["errorCode"] == "vendor_pnpm_legacy_absolute_specifier"),
        "the absolute-specifier caveat must be surfaced: {env}"
    );

    let tgz_rel = format!(".socket/vendor/npm/{UUID}/{DEP}-{DEP_VERSION}.tgz");
    assert!(
        proj.join(&tgz_rel).is_file(),
        "tarball missing at {tgz_rel}"
    );

    // package.json gained the versioned override.
    let pkg_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&pkg_path).unwrap()).unwrap();
    assert_eq!(
        pkg_json["pnpm"]["overrides"][format!("{DEP}@{DEP_VERSION}")].as_str(),
        Some(format!("file:{tgz_rel}").as_str()),
        "package.json must gain pnpm.overrides: {pkg_json}"
    );

    // The lock is byte-identical to what the REAL pnpm serialized for this
    // end state (spike p7/p8), with the live absolute root + integrity.
    let abs = socket_patch_core::vendor::pnpm_lock_legacy::normalize_canonical_root(
        &std::fs::canonicalize(&proj).unwrap().display().to_string(),
    );
    let expected = after_template
        .replace("{UUID}", UUID)
        .replace("{ABS}", &abs)
        .replace("{INT}", &tarball_integrity(&proj.join(&tgz_rel)));
    let lock_after = std::fs::read_to_string(&lock_path).unwrap();
    assert_eq!(
        lock_after, expected,
        "{version} lock must match the pnpm-captured after shape byte-for-byte"
    );

    // pnpm <= 8 reads overrides only from package.json — creating a
    // workspace file would flip the project into workspace mode.
    assert!(
        !proj.join("pnpm-workspace.yaml").exists(),
        "legacy wiring must not create pnpm-workspace.yaml"
    );

    // 2. Idempotency: re-run skips (`already_vendored`), all bytes stable.
    let pkg_wired = std::fs::read(&pkg_path).unwrap();
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "re-vendor.\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let env2 = parse_envelope(&stdout);
    assert!(
        env2["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "skipped" && e["errorCode"] == "already_vendored"),
        "in-sync rerun must report already_vendored: {env2}"
    );
    assert_eq!(
        std::fs::read_to_string(&lock_path).unwrap(),
        lock_after,
        "re-vendor must leave the lock byte-identical"
    );
    assert_eq!(
        std::fs::read(&pkg_path).unwrap(),
        pkg_wired,
        "re-vendor must leave package.json byte-identical"
    );

    // 3. Revert: both files byte-restored, artifact gone.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "revert.\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["summary"]["removed"], 1, "one entry reverted: {renv}");
    assert_eq!(
        std::fs::read(&pkg_path).unwrap(),
        pkg_before,
        "revert must restore package.json byte-identical"
    );
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_before,
        "revert must restore pnpm-lock.yaml byte-identical"
    );
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
}

// ── gated real-pnpm two-document lock legs (#466) ─────────────────────

/// pnpm 12 with `packageManager` set: `pnpm-lock.yaml` is two documents
/// (pnpm's `packageManagerDependencies` env document, then the project
/// lock). Vendoring used to refuse `vendor_lock_entry_not_found` here.
#[test]
fn pnpm12_package_manager_two_document_lock_vendors_and_reverts() {
    run_two_document_capstone("pnpm@12.8.1", DEP, DEP_VERSION, true, false);
}

/// pnpm 11 config dependency sharing the vendored package's key: the env
/// document carries its own `is-number@7.0.0`. Vendoring used to report
/// success after rewriting the env document, and a fresh frozen install
/// then failed.
#[test]
fn pnpm11_config_dependency_two_document_lock_vendors_the_project_copy() {
    run_two_document_capstone("pnpm@11.27.0", "is-number", "7.0.0", false, true);
}

/// pnpm 12 with both: `packageManager` set and a config dependency sharing
/// the vendored package's key.
#[test]
fn pnpm12_config_dependency_and_package_manager_two_document_lock() {
    run_two_document_capstone("pnpm@12.8.1", "is-number", "7.0.0", true, true);
}

/// Vendor `dep` into a real two-document lock, prove a fresh checkout's
/// frozen install lands the patched bytes in the project copy (the env
/// document byte-untouched; a config dependency's own copy stays the
/// registry's, with a `vendor_config_dependency_unpatched` warning), and
/// revert byte-for-byte.
fn run_two_document_capstone(
    pm: &str,
    dep: &str,
    version: &str,
    package_manager: bool,
    config_dep: bool,
) {
    if !has_corepack_pm(pm) {
        println!("SKIP: `corepack {pm}` unavailable");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let mut pkg_doc = serde_json::json!({
        "name": "pnpm-two-doc",
        "version": "0.0.0",
        "private": true,
        "dependencies": { dep: version },
    });
    if package_manager {
        pkg_doc["packageManager"] = serde_json::json!(pm);
    }
    std::fs::write(
        proj.join("package.json"),
        format!("{}\n", serde_json::to_string_pretty(&pkg_doc).unwrap()),
    )
    .unwrap();
    let store = tmp.path().join("pnpm-store");
    let store = store.to_str().unwrap();
    let config = format!("{dep}@{version}");
    let mut steps: Vec<Vec<&str>> = Vec::new();
    if config_dep {
        steps.push(vec!["add", "--config", &config, "--store-dir", store]);
    }
    steps.push(vec!["install", "--store-dir", store]);
    for args in steps {
        let out = corepack(&proj, pm, &args);
        if !out.status.success() {
            assert!(!pnpm_required(), "required {pm} fixture failed: {out:?}");
            println!("SKIP ({pm}): fixture `pnpm {args:?}` failed: {out:?}");
            return;
        }
    }

    let lock_path = proj.join("pnpm-lock.yaml");
    let ws_path = proj.join("pnpm-workspace.yaml");
    let pkg_path = proj.join("package.json");
    let lock_before = std::fs::read_to_string(&lock_path).unwrap();
    let ws_before = std::fs::read(&ws_path).ok();
    let pkg_before = std::fs::read(&pkg_path).unwrap();
    let env_doc = |lock: &str| {
        let docs: Vec<&str> = lock.split("\n---\n").collect();
        assert!(
            lock.starts_with("---\n") && docs.len() == 2,
            "{pm} must write a two-document lock:\n{lock}"
        );
        (docs[0].to_string(), docs[1].to_string())
    };
    let (env_before, _) = env_doc(&lock_before);

    let installed_index = proj.join("node_modules").join(dep).join("index.js");
    let orig = std::fs::read(&installed_index).expect("installed index.js");
    let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
    let purl = format!("pkg:npm/{dep}@{version}");
    stage_patch(&proj, &purl, "package/index.js", &orig, &patched);
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "vendor failed ({pm}):\n{stdout}\n{stderr}");
    let env = parse_envelope(&stdout);
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    assert_eq!(
        stdout.contains("vendor_config_dependency_unpatched"),
        config_dep,
        "{env}"
    );
    let lock_after = std::fs::read_to_string(&lock_path).unwrap();
    let (env_after, project_after) = env_doc(&lock_after);
    assert_eq!(env_after, env_before, "the env document is never edited");
    assert!(
        project_after.contains(&format!("{dep}@file:.socket/vendor/npm/{UUID}/")),
        "the project document is wired:\n{lock_after}"
    );

    // Fresh checkout: committable files only, empty store, frozen.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    for file in ["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"] {
        std::fs::copy(proj.join(file), fresh.join(file)).unwrap();
    }
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    let fresh_store = tmp.path().join("fresh-store");
    let ci = corepack(
        &fresh,
        pm,
        &[
            "install",
            "--frozen-lockfile",
            "--store-dir",
            fresh_store.to_str().unwrap(),
        ],
    );
    assert!(ci.status.success(), "fresh frozen install ({pm}): {ci:?}");
    let landed = std::fs::read(fresh.join("node_modules").join(dep).join("index.js")).unwrap();
    assert!(
        landed.starts_with(MARKER.as_bytes()),
        "the project copy installs the vendored bytes ({pm})"
    );
    if config_dep {
        let config_copy = fresh
            .join("node_modules/.pnpm-config")
            .join(dep)
            .join("index.js");
        let config_bytes = std::fs::read(&config_copy).expect("config dependency installed");
        assert!(
            !config_bytes.starts_with(MARKER.as_bytes()),
            "the config dependency's copy is the registry's, as the warning says"
        );
    }

    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "revert failed ({pm}):\n{stdout}\n{stderr}");
    assert_eq!(std::fs::read_to_string(&lock_path).unwrap(), lock_before);
    assert_eq!(std::fs::read(&pkg_path).unwrap(), pkg_before);
    assert_eq!(std::fs::read(&ws_path).ok(), ws_before);
    assert!(!proj.join(".socket/vendor").exists());
}

/// #935, the vendored half: workspace member `a` installs the registry
/// release while member `b` installs a `file:` directory copy of the same
/// `name@version`. The override vendoring writes reaches only the registry
/// edge, so pnpm keeps installing `b`'s copy from the user's bytes. The run
/// still vendors `a`'s copy, and now names `b`'s with
/// `vendor_copy_unpatched` instead of reporting a clean success. The fresh
/// frozen install proves what the warning says.
#[test]
fn pnpm_vendor_names_a_file_copy_of_the_vendored_release() {
    let pm = PNPM_PRIMARY;
    if !has_corepack_pm(pm) {
        println!("SKIP: `corepack {pm}` unavailable");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let write = |rel: &str, text: &str| {
        let path = proj.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(
        "package.json",
        "{\n  \"name\": \"root\",\n  \"version\": \"1.0.0\",\n  \"private\": true\n}\n",
    );
    write("pnpm-workspace.yaml", "packages:\n  - packages/*\n");
    write(
        "packages/a/package.json",
        &format!(r#"{{"name":"a","version":"1.0.0","dependencies":{{"{DEP}":"{DEP_VERSION}"}}}}"#),
    );
    write(
        "packages/b/package.json",
        &format!(
            r#"{{"name":"b","version":"1.0.0","dependencies":{{"{DEP}":"file:../../forks/{DEP}"}}}}"#
        ),
    );
    write(
        &format!("forks/{DEP}/package.json"),
        &format!(r#"{{"name":"{DEP}","version":"{DEP_VERSION}","main":"index.js"}}"#),
    );
    write(
        &format!("forks/{DEP}/index.js"),
        "module.exports = 'fork';\n",
    );

    let store = tmp.path().join("pnpm-store");
    let install = corepack(
        &proj,
        pm,
        &["install", "--store-dir", store.to_str().unwrap()],
    );
    if !install.status.success() {
        assert!(
            !pnpm_required(),
            "required {pm} fixture install failed: {install:?}"
        );
        println!("SKIP ({pm}): fixture `pnpm install` failed: {install:?}");
        return;
    }
    let lock_path = proj.join("pnpm-lock.yaml");
    let copy_key = format!("{DEP}@file:forks/{DEP}");
    assert!(
        std::fs::read_to_string(&lock_path)
            .unwrap()
            .contains(&format!("  {copy_key}:\n")),
        "the fixture locks the file: copy"
    );

    let orig = std::fs::read(
        proj.join("packages/a/node_modules")
            .join(DEP)
            .join("index.js"),
    )
    .expect("member a's registry copy is installed");
    let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
    let purl = format!("pkg:npm/{DEP}@{DEP_VERSION}");
    stage_patch(&proj, &purl, "package/index.js", &orig, &patched);
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "vendor failed ({pm}):\n{stdout}\n{stderr}");
    let env = parse_envelope(&stdout);
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    let copies: Vec<&serde_json::Value> = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["errorCode"] == "vendor_copy_unpatched")
        .collect();
    assert_eq!(copies.len(), 1, "exactly one event names the copy: {env}");
    let detail = copies[0].to_string();
    assert!(
        detail.contains(&format!("`{copy_key}`")) && detail.contains("UNPATCHED"),
        "the warning names the copy's lock entry: {detail}"
    );

    // Fresh checkout, empty store, frozen: a gets the vendored bytes, b
    // keeps the fork, exactly as the warning says.
    let fresh = tmp.path().join("fresh");
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    common::fs_tree::copy_tree(&proj.join("forks"), &fresh.join("forks"));
    for file in [
        "package.json",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        "packages/a/package.json",
        "packages/b/package.json",
    ] {
        std::fs::create_dir_all(fresh.join(file).parent().unwrap()).unwrap();
        std::fs::copy(proj.join(file), fresh.join(file)).unwrap();
    }
    let fresh_store = tmp.path().join("fresh-store");
    let ci = corepack(
        &fresh,
        pm,
        &[
            "install",
            "--frozen-lockfile",
            "--store-dir",
            fresh_store.to_str().unwrap(),
        ],
    );
    assert!(ci.status.success(), "fresh frozen install ({pm}): {ci:?}");
    let landed = |member: &str| {
        std::fs::read(
            fresh
                .join("packages")
                .join(member)
                .join("node_modules")
                .join(DEP)
                .join("index.js"),
        )
        .unwrap()
    };
    assert!(
        landed("a").starts_with(MARKER.as_bytes()),
        "a installs the vendored bytes"
    );
    assert_eq!(
        landed("b"),
        b"module.exports = 'fork';\n",
        "b keeps the fork"
    );
}

// ── gated real-pnpm legacy lifecycle legs ─────────────────────────────

#[test]
fn pnpm7_real_lifecycle_same_path_frozen_and_moved_checkout_offline() {
    if !has_corepack_pm(PNPM_LEGACY_7) {
        println!("SKIP: `corepack {PNPM_LEGACY_7}` unavailable");
        return;
    }
    run_legacy_capstone(PNPM_LEGACY_7, "lockfileVersion: 5.4", "proj");
}

#[test]
fn pnpm8_real_lifecycle_same_path_frozen_and_moved_checkout_offline() {
    if !has_corepack_pm(PNPM_LEGACY_8) {
        println!("SKIP: `corepack {PNPM_LEGACY_8}` unavailable");
        return;
    }
    run_legacy_capstone(PNPM_LEGACY_8, "lockfileVersion: '6.0'", "proj");
}

/// Project dir names holding a YAML indicator (#754). Windows forbids `:`
/// in a path component, so the `: ` case runs on unix only.
#[cfg(not(windows))]
const YAML_INDICATOR_DIRS: &[&str] = &["hash #x", "colon: x"];
#[cfg(windows)]
const YAML_INDICATOR_DIRS: &[&str] = &["hash #x"];

/// #754: the absolute specifier lands in the lock under a project path
/// holding YAML indicators. Unquoted, ` #` turned the rest of the path
/// into a comment (ERR_PNPM_OUTDATED_LOCKFILE) and `: ` broke the line
/// (ERR_PNPM_BROKEN_LOCKFILE); the same-path frozen install must pass.
#[test]
fn pnpm7_real_lifecycle_under_yaml_indicator_paths() {
    if !has_corepack_pm(PNPM_LEGACY_7) {
        println!("SKIP: `corepack {PNPM_LEGACY_7}` unavailable");
        return;
    }
    for dir in YAML_INDICATOR_DIRS {
        run_legacy_capstone(PNPM_LEGACY_7, "lockfileVersion: 5.4", dir);
    }
}

#[test]
fn pnpm8_real_lifecycle_under_yaml_indicator_paths() {
    if !has_corepack_pm(PNPM_LEGACY_8) {
        println!("SKIP: `corepack {PNPM_LEGACY_8}` unavailable");
        return;
    }
    for dir in YAML_INDICATOR_DIRS {
        run_legacy_capstone(PNPM_LEGACY_8, "lockfileVersion: '6.0'", dir);
    }
}

/// #956: a scoped package's rekeyed packages entry must keep the lock
/// loadable. An unquoted `name: @scope/pkg` is invalid YAML, so every
/// frozen install failed with ERR_PNPM_BROKEN_LOCKFILE after a successful
/// vendor.
const SCOPED_DEP: &str = "@isaacs/string-locale-compare";
const SCOPED_DEP_VERSION: &str = "1.1.0";

#[test]
fn pnpm7_real_lifecycle_scoped_package() {
    if !has_corepack_pm(PNPM_LEGACY_7) {
        println!("SKIP: `corepack {PNPM_LEGACY_7}` unavailable");
        return;
    }
    run_legacy_capstone_for(
        PNPM_LEGACY_7,
        "lockfileVersion: 5.4",
        "proj",
        SCOPED_DEP,
        SCOPED_DEP_VERSION,
    );
}

#[test]
fn pnpm8_real_lifecycle_scoped_package() {
    if !has_corepack_pm(PNPM_LEGACY_8) {
        println!("SKIP: `corepack {PNPM_LEGACY_8}` unavailable");
        return;
    }
    run_legacy_capstone_for(
        PNPM_LEGACY_8,
        "lockfileVersion: '6.0'",
        "proj",
        SCOPED_DEP,
        SCOPED_DEP_VERSION,
    );
}

/// Full lifecycle against the REAL pinned legacy pnpm, spike-proven flags:
///
/// 1. online fixture install (skip when the registry is unreachable);
/// 2. vendor --json --offline wires package.json + the legacy lock (no
///    pnpm-workspace.yaml);
/// 3. SAME-PATH strict proof: wipe node_modules, EMPTY store,
///    `install --frozen-lockfile --offline` → marker bytes (the absolute
///    specifier matches this checkout, spike probe A);
/// 4. MOVED-CHECKOUT proof: committables copied to a different dir with a
///    dead-registry .npmrc and an EMPTY store — `--frozen-lockfile` MUST
///    fail (pnpm <= 8's path-bound frozen check, spike probe B pins the
///    documented limitation) and plain `install --offline` MUST land the
///    marker bytes (probe C);
/// 5. idempotent re-vendor (byte-stable, already_vendored);
/// 6. revert restores both files byte-identical and removes .socket/vendor.
fn run_legacy_capstone(pm: &str, lock_head: &str, proj_dir: &str) {
    run_legacy_capstone_for(pm, lock_head, proj_dir, DEP, DEP_VERSION);
}

/// [`run_legacy_capstone`] for any registry package `dep@version`.
fn run_legacy_capstone_for(pm: &str, lock_head: &str, proj_dir: &str, dep: &str, version: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join(proj_dir);
    std::fs::create_dir_all(&proj).unwrap();
    let pkg_doc = serde_json::json!({
        "name": "pnpm-legacy-capstone",
        "version": "0.0.0",
        "private": true,
        "dependencies": { dep: version },
    });
    std::fs::write(
        proj.join("package.json"),
        format!("{}\n", serde_json::to_string_pretty(&pkg_doc).unwrap()),
    )
    .unwrap();

    // 1. REAL fixture install (network allowed here, private store).
    let store = tmp.path().join("pnpm-store");
    let install = corepack(
        &proj,
        pm,
        &["install", "--store-dir", store.to_str().unwrap()],
    );
    if !install.status.success() {
        assert!(
            !pnpm_required(),
            "required {pm} fixture install failed: {install:?}"
        );
        println!(
            "SKIP legacy capstone ({pm}): fixture `pnpm install` failed (registry \
             unreachable?):\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        return;
    }

    let installed_index = proj.join("node_modules").join(dep).join("index.js");
    let orig = std::fs::read(&installed_index).expect("installed index.js");
    let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
    let purl = format!("pkg:npm/{dep}@{version}");
    stage_patch(&proj, &purl, "package/index.js", &orig, &patched);

    let lock_path = proj.join("pnpm-lock.yaml");
    let pkg_path = proj.join("package.json");
    let lock_before = std::fs::read(&lock_path).expect("lock after pnpm install");
    let pkg_before = std::fs::read(&pkg_path).unwrap();
    let lock_before_str = String::from_utf8(lock_before.clone()).unwrap();
    assert!(
        lock_before_str.starts_with(lock_head),
        "fixture must be a {lock_head} lock:\n{lock_before_str}"
    );

    // 2. Vendor (offline).
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "vendor failed ({pm}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_envelope(&stdout);
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    let tgz_rel = format!(".socket/vendor/npm/{UUID}/{dep}-{version}.tgz");
    assert!(proj.join(&tgz_rel).is_file());
    assert!(
        !proj.join("pnpm-workspace.yaml").exists(),
        "legacy wiring must not create pnpm-workspace.yaml ({pm})"
    );
    let lock_after = std::fs::read_to_string(&lock_path).unwrap();
    // pnpm single-quotes an `@`-leading (scoped) key.
    let override_key = if dep.starts_with('@') {
        format!("'{dep}@{version}'")
    } else {
        format!("{dep}@{version}")
    };
    let abs = socket_patch_core::vendor::pnpm_lock_legacy::normalize_canonical_root(
        &std::fs::canonicalize(&proj).unwrap().display().to_string(),
    );
    assert!(
        lock_after.contains(&format!("{override_key}: file:{tgz_rel}")),
        "lock overrides must point at the vendored tarball ({pm}):\n{lock_after}"
    );
    assert!(
        lock_after.contains(&format!("file:{abs}/{tgz_rel}")),
        "lock specifier must carry pnpm <= 8's absolutized spelling ({pm}):\n{lock_after}"
    );
    eprintln!("VENDOR OK ({pm})");

    // 3. SAME-PATH strict proof: wipe node_modules, EMPTY store, the
    //    spike-proven strictest invocation.
    std::fs::remove_dir_all(proj.join("node_modules")).unwrap();
    let same_store = tmp.path().join("store-same");
    let mut ci = corepack(
        &proj,
        pm,
        &[
            "install",
            "--frozen-lockfile",
            "--offline",
            "--store-dir",
            same_store.to_str().unwrap(),
        ],
    );
    let relative_spec = keeps_relative_file_overrides(pm);
    if relative_spec {
        // pnpm 7.0-7.17 keep a `file:` override's specifier RELATIVE, so
        // their frozen check refuses the absolutized spelling the legacy
        // backend writes (pnpm >= 7.18 absolutizes). The committable set
        // still installs the vendored bytes without the frozen flag.
        assert!(
            !ci.status.success()
                && String::from_utf8_lossy(&ci.stdout).contains("ERR_PNPM_OUTDATED_LOCKFILE"),
            "{pm} was expected to refuse the absolutized override specifier: {ci:?}"
        );
        ci = corepack(
            &proj,
            pm,
            &[
                "install",
                "--offline",
                "--no-frozen-lockfile",
                "--store-dir",
                same_store.to_str().unwrap(),
            ],
        );
    }
    assert!(
        ci.status.success(),
        "same-path `install --frozen-lockfile --offline` must succeed from the vendored \
         tarball ({pm}).\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    let same_installed = std::fs::read(&installed_index).unwrap();
    assert_eq!(
        same_installed, patched,
        "same-path frozen+offline install must land the patched bytes ({pm})"
    );
    eprintln!("SAME-PATH FROZEN INSTALL OK ({pm})");

    // The lock must be byte-stable under pnpm's own re-serialization (the
    // relative-spelling releases re-spell the specifier: restore ours).
    if relative_spec {
        std::fs::write(&lock_path, &lock_after).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&lock_path).unwrap(),
        lock_after,
        "pnpm's own install must leave the spliced lock byte-identical ({pm})"
    );

    // 4. MOVED-CHECKOUT proof (different absolute path, dead registry,
    //    EMPTY store): frozen fails — the documented pnpm <= 8 limitation —
    //    and plain --offline lands the marker.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(&pkg_path, fresh.join("package.json")).unwrap();
    std::fs::copy(&lock_path, fresh.join("pnpm-lock.yaml")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    std::fs::write(fresh.join(".npmrc"), "registry=http://127.0.0.1:1/\n").unwrap();

    let fresh_store = tmp.path().join("store-fresh");
    let frozen = corepack(
        &fresh,
        pm,
        &[
            "install",
            "--frozen-lockfile",
            "--offline",
            "--store-dir",
            fresh_store.to_str().unwrap(),
        ],
    );
    assert!(
        !frozen.status.success(),
        "pnpm <= 8's frozen check is path-bound (absolute specifier): a moved checkout \
         passing --frozen-lockfile would invalidate the documented caveat ({pm})"
    );

    // `--no-frozen-lockfile` is load-bearing, not belt-and-braces: pnpm
    // defaults --frozen-lockfile ON when CI=true, and the moved-checkout
    // recovery WORKS by re-resolving the path-bound absolute specifier —
    // frozen semantics skip that re-resolution and fail (observed on CI:
    // ERR_PNPM_OUTDATED_LOCKFILE on pnpm 8, stale-path install on pnpm 7).
    let plain = corepack(
        &fresh,
        pm,
        &[
            "install",
            "--offline",
            "--no-frozen-lockfile",
            "--store-dir",
            fresh_store.to_str().unwrap(),
        ],
    );
    assert!(
        plain.status.success(),
        "moved-checkout `install --offline --no-frozen-lockfile` must succeed from the \
         vendored tarball ({pm}).\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&plain.stdout),
        String::from_utf8_lossy(&plain.stderr),
    );
    let fresh_installed =
        std::fs::read(fresh.join("node_modules").join(dep).join("index.js")).unwrap();
    assert_eq!(
        fresh_installed, patched,
        "moved-checkout install must land the patched bytes ({pm})"
    );
    eprintln!("MOVED-CHECKOUT OFFLINE INSTALL OK ({pm})");
    assert_manifestless_vendored_vex(
        &fresh,
        pm,
        &purl,
        &patched,
        &[
            ("pnpm-lock.yaml", Some(lock_before.clone())),
            ("package.json", Some(pkg_before.clone())),
        ],
        pm,
    );

    // 5. Idempotency in the original project.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "re-vendor failed ({pm}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env2 = parse_envelope(&stdout);
    assert!(
        env2["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "skipped" && e["errorCode"] == "already_vendored"),
        "in-sync rerun must report already_vendored ({pm}): {env2}"
    );
    assert_eq!(
        std::fs::read_to_string(&lock_path).unwrap(),
        lock_after,
        "re-vendor must be byte-stable ({pm})"
    );

    // 6. Revert restores the pair byte-identical.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "revert failed ({pm}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["summary"]["removed"], 1, "{renv}");
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_before,
        "revert must restore pnpm-lock.yaml byte-identical ({pm})"
    );
    assert_eq!(
        std::fs::read(&pkg_path).unwrap(),
        pkg_before,
        "revert must restore package.json byte-identical ({pm})"
    );
    assert!(!proj.join(".socket/vendor").exists());
    eprintln!("REVERT OK ({pm})");
}

/// #362: pnpm's `virtualStoreDir` moves the virtual store, and a
/// transitive dependency lives only there. Agent-mode `apply` must find
/// it through `node_modules/.modules.yaml` and patch the copy Node
/// loads, and `rollback` must restore it: both for a store next to
/// `node_modules` and for one inside it under a custom hidden name.
#[test]
fn pnpm_agent_apply_patches_a_transitive_dep_in_a_relocated_virtual_store() {
    if !has_corepack_pm(PNPM_PRIMARY) {
        println!("SKIP: `corepack {PNPM_PRIMARY}` unavailable");
        return;
    }
    for (setting, store_rel) in [
        (".vstore", ".vstore"),
        ("node_modules/.custom", "node_modules/.custom"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(
            proj.join("package.json"),
            r#"{"name":"vsd","version":"0.0.0","private":true,"dependencies":{"is-odd":"3.0.1"}}"#,
        )
        .unwrap();
        std::fs::write(
            proj.join("pnpm-workspace.yaml"),
            format!("virtualStoreDir: {setting}\n"),
        )
        .unwrap();
        let store = tmp.path().join("pnpm-store");
        let install = corepack(
            &proj,
            PNPM_PRIMARY,
            &["install", "--store-dir", store.to_str().unwrap()],
        );
        if !install.status.success() {
            assert!(!pnpm_required(), "fixture install failed: {install:?}");
            println!("SKIP: fixture `pnpm install` failed: {install:?}");
            return;
        }
        // is-odd@3.0.1 depends on is-number@6.0.0: transitive, store-only.
        let copy = proj
            .join(store_rel)
            .join("is-number@6.0.0/node_modules/is-number");
        let index = copy.join("index.js");
        let orig = std::fs::read(&index)
            .unwrap_or_else(|e| panic!("{setting}: pnpm put is-number at {}: {e}", copy.display()));
        let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
        stage_patch(
            &proj,
            "pkg:npm/is-number@6.0.0",
            "package/index.js",
            &orig,
            &patched,
        );
        std::fs::write(proj.join(".socket/blobs").join(git_sha256(&orig)), &orig).unwrap();
        let cwd = proj.to_str().unwrap();

        let (code, stdout, stderr) =
            run_socket(&proj, &["apply", "--json", "--offline", "--cwd", cwd]);
        assert_eq!(code, 0, "{setting}: apply failed.\n{stdout}\n{stderr}");
        let env = parse_envelope(&stdout);
        assert_eq!(env["summary"]["applied"], 1, "{setting}: {env}");
        assert_eq!(std::fs::read(&index).unwrap(), patched, "{setting}");
        // Node loads that very copy.
        let script = "const p=require('path');process.stdout.write(require('fs').readFileSync(\
             require.resolve('is-number',{paths:[p.dirname(require.resolve('is-odd'))]}),'utf8'))";
        let out = Command::new("node")
            .args(["-e", script])
            .current_dir(&proj)
            .output()
            .expect("node runs");
        assert!(
            String::from_utf8_lossy(&out.stdout).starts_with(MARKER),
            "{setting}: {out:?}"
        );

        let (code, stdout, stderr) = run_socket(&proj, &["rollback", "--json", "--cwd", cwd]);
        assert_eq!(code, 0, "{setting}: rollback failed.\n{stdout}\n{stderr}");
        assert_eq!(std::fs::read(&index).unwrap(), orig, "{setting}");
    }
}

/// #360: on pnpm 10.5+ a project may keep its `overrides:` in
/// pnpm-workspace.yaml, and a package.json `pnpm.overrides` then REPLACES
/// them. Vendoring must wire only the workspace file and the lock, so the
/// committable set still frozen-installs (no
/// ERR_PNPM_LOCKFILE_CONFIG_MISMATCH) with the user's override intact and
/// the patched bytes installed, and `vendor --revert` restores every file.
#[test]
fn pnpm_vendor_keeps_user_workspace_overrides_authoritative() {
    if !has_corepack_pm(PNPM_PRIMARY) {
        println!("SKIP: `corepack {PNPM_PRIMARY}` unavailable");
        return;
    }
    let pm = PNPM_PRIMARY;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let pkg_before = format!(
        "{{\"name\":\"ws-overrides\",\"version\":\"0.0.0\",\"private\":true,\
         \"dependencies\":{{\"{DEP}\":\"{DEP_VERSION}\",\"is-odd\":\"3.0.1\"}}}}\n"
    );
    let ws_before = "packages:\n  - '.'\noverrides:\n  is-number: 7.0.0\n";
    std::fs::write(proj.join("package.json"), &pkg_before).unwrap();
    std::fs::write(proj.join("pnpm-workspace.yaml"), ws_before).unwrap();

    let store = tmp.path().join("pnpm-store");
    let install = corepack(
        &proj,
        pm,
        &["install", "--store-dir", store.to_str().unwrap()],
    );
    if !install.status.success() {
        assert!(!pnpm_required(), "fixture install failed: {install:?}");
        println!("SKIP: fixture `pnpm install` failed: {install:?}");
        return;
    }
    let lock_path = proj.join("pnpm-lock.yaml");
    let lock_before = std::fs::read_to_string(&lock_path).unwrap();
    if !lock_before.contains("overrides:\n  is-number: 7.0.0\n") {
        // pnpm 10.0-10.4 ignore workspace-file overrides; nothing to prove.
        println!("SKIP: {pm} does not read overrides from pnpm-workspace.yaml");
        return;
    }

    let index = proj.join("node_modules").join(DEP).join("index.js");
    let orig = std::fs::read(&index).unwrap();
    let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
    let purl = format!("pkg:npm/{DEP}@{DEP_VERSION}");
    stage_patch(&proj, &purl, "package/index.js", &orig, &patched);
    let cwd = proj.to_str().unwrap();

    let (code, stdout, stderr) =
        run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
    assert_eq!(code, 0, "vendor failed.\n{stdout}\n{stderr}");
    let env = parse_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    assert_eq!(
        std::fs::read_to_string(proj.join("package.json")).unwrap(),
        pkg_before,
        "package.json must not gain a pnpm.overrides that shadows the workspace overrides"
    );
    let ws_after = std::fs::read_to_string(proj.join("pnpm-workspace.yaml")).unwrap();
    assert!(
        ws_after.starts_with(ws_before)
            && ws_after.contains(&format!("{DEP}@{DEP_VERSION}: file:")),
        "{ws_after}"
    );

    // Fresh checkout of the committable files, empty store.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    for file in ["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"] {
        std::fs::copy(proj.join(file), fresh.join(file)).unwrap();
    }
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    let fresh_store = tmp.path().join("fresh-pnpm-store");
    let ci = corepack(
        &fresh,
        pm,
        &[
            "install",
            "--frozen-lockfile",
            "--store-dir",
            fresh_store.to_str().unwrap(),
        ],
    );
    assert!(
        ci.status.success(),
        "fresh `pnpm install --frozen-lockfile` must accept the vendored wiring.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert_eq!(
        std::fs::read(fresh.join("node_modules").join(DEP).join("index.js")).unwrap(),
        patched,
        "the patched bytes are installed"
    );
    // The user's override still applies: is-odd's is-number is 7.0.0.
    let script = "const p=require('path');process.stdout.write(require(require.resolve(\
         'is-number/package.json',{paths:[p.dirname(require.resolve('is-odd'))]})).version)";
    let out = Command::new("node")
        .args(["-e", script])
        .current_dir(&fresh)
        .output()
        .expect("node runs");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "7.0.0", "{out:?}");

    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--revert", "--json", "--cwd", cwd]);
    assert_eq!(code, 0, "revert failed.\n{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(proj.join("package.json")).unwrap(),
        pkg_before
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("pnpm-workspace.yaml")).unwrap(),
        ws_before
    );
    assert_eq!(std::fs::read_to_string(&lock_path).unwrap(), lock_before);
}

/// #957: pnpm 9+ writes a scoped `npm:` alias's target quoted
/// (`version: '@isaacs/string-locale-compare@1.1.0'` in the root
/// importer, `sl: '@isaacs/…@1.1.0'` in a dependent's snapshot). Vendoring
/// can't rewrite that reference, so it must refuse the package — exactly as
/// it refuses the unscoped `npm:left-pad@1.3.0` alias — instead of
/// reporting success over a lock whose frozen install fails with
/// ERR_PNPM_LOCKFILE_MISSING_DEPENDENCY. The lock, package.json and
/// `.socket/vendor` stay untouched, and the untouched lock still
/// frozen-installs.
#[test]
fn pnpm_vendor_refuses_quoted_scoped_alias_references() {
    if !has_corepack_pm(PNPM_PRIMARY) {
        println!("SKIP: `corepack {PNPM_PRIMARY}` unavailable");
        return;
    }
    let pm = PNPM_PRIMARY;
    const SCOPED: &str = "@isaacs/string-locale-compare";
    const SCOPED_VERSION: &str = "1.1.0";
    let alias = format!("npm:{SCOPED}@{SCOPED_VERSION}");

    for shape in ["importer", "snapshot"] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let deps = if shape == "importer" {
            serde_json::json!({ "sl": alias })
        } else {
            // A local tarball dependency that itself aliases the scoped
            // package, so the quoted reference lands in its snapshot.
            let pkg = tmp.path().join("host").join("package");
            std::fs::create_dir_all(&pkg).unwrap();
            let host = serde_json::json!({
                "name": "host",
                "version": "1.0.0",
                "dependencies": { "sl": alias },
            });
            std::fs::write(pkg.join("package.json"), host.to_string()).unwrap();
            std::fs::write(pkg.join("index.js"), "module.exports = require('sl');\n").unwrap();
            let tar = Command::new("tar")
                .args(["-czf"])
                .arg(proj.join("host-1.0.0.tgz"))
                .arg("package")
                .current_dir(tmp.path().join("host"))
                .output()
                .expect("tar runs");
            assert!(tar.status.success(), "{tar:?}");
            serde_json::json!({ "host": "file:./host-1.0.0.tgz" })
        };
        let pkg_doc = serde_json::json!({
            "name": "scoped-alias",
            "version": "0.0.0",
            "private": true,
            "dependencies": deps,
        });
        let pkg_before = format!("{}\n", serde_json::to_string_pretty(&pkg_doc).unwrap());
        std::fs::write(proj.join("package.json"), &pkg_before).unwrap();

        let store = tmp.path().join("pnpm-store");
        let install = corepack(
            &proj,
            pm,
            &["install", "--store-dir", store.to_str().unwrap()],
        );
        if !install.status.success() {
            assert!(!pnpm_required(), "fixture install failed: {install:?}");
            println!("SKIP: fixture `pnpm install` failed: {install:?}");
            return;
        }
        let lock_path = proj.join("pnpm-lock.yaml");
        let lock_before = std::fs::read_to_string(&lock_path).unwrap();
        let quoted = format!("'{SCOPED}@{SCOPED_VERSION}'");
        let reference = if shape == "importer" {
            format!("        version: {quoted}\n")
        } else {
            format!("      sl: {quoted}\n")
        };
        assert!(
            lock_before.contains(&reference),
            "{shape}: pnpm wrote the quoted alias reference:\n{lock_before}"
        );

        let installed = if shape == "importer" {
            proj.join("node_modules/sl/index.js")
        } else {
            proj.join(format!(
                "node_modules/.pnpm/{}@{SCOPED_VERSION}/node_modules/{SCOPED}/index.js",
                SCOPED.replace('/', "+")
            ))
        };
        let orig = std::fs::read(&installed)
            .unwrap_or_else(|e| panic!("{shape}: installed {}: {e}", installed.display()));
        let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
        let purl = format!("pkg:npm/{SCOPED}@{SCOPED_VERSION}");
        stage_patch(&proj, &purl, "package/index.js", &orig, &patched);
        let cwd = proj.to_str().unwrap();

        let (code, stdout, stderr) =
            run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
        let env = parse_envelope(&stdout);
        assert_ne!(code, 0, "{shape}: the refusal fails the run.\n{env}");
        assert_eq!(
            env["summary"]["applied"], 0,
            "{shape}: a quoted scoped alias must not vendor.\n{env}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("vendor_lock_entry_unsupported") && stdout.contains("aliased"),
            "{shape}: the refusal names the aliased reference: {env}"
        );
        assert_eq!(
            std::fs::read_to_string(&lock_path).unwrap(),
            lock_before,
            "{shape}: lock untouched"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("package.json")).unwrap(),
            pkg_before,
            "{shape}: package.json untouched"
        );
        assert!(
            !proj.join(format!(".socket/vendor/npm/{UUID}")).exists(),
            "{shape}: a refused vendor leaves no artifact"
        );

        // The untouched lock still frozen-installs from a fresh checkout.
        let fresh = tmp.path().join("fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        for file in ["package.json", "pnpm-lock.yaml"] {
            std::fs::copy(proj.join(file), fresh.join(file)).unwrap();
        }
        if shape == "snapshot" {
            std::fs::copy(proj.join("host-1.0.0.tgz"), fresh.join("host-1.0.0.tgz")).unwrap();
        }
        let ci = corepack(
            &fresh,
            pm,
            &[
                "install",
                "--frozen-lockfile",
                "--store-dir",
                store.to_str().unwrap(),
            ],
        );
        assert!(
            ci.status.success(),
            "{shape}: fresh frozen install of the untouched lock.\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&ci.stdout),
            String::from_utf8_lossy(&ci.stderr),
        );
    }
}

/// #2526: pnpm applies a `name@version` override only to a dependency whose
/// specifier is a semver range that admits the version. A dist-tag, a
/// registry tarball URL and an `npm:` alias of the package's own name are
/// no range, so pnpm leaves such a dependency alone. Vendoring used to
/// rewrite its lock entry all the same and report success over a lock whose
/// frozen install fails with ERR_PNPM_OUTDATED_LOCKFILE (and whose plain
/// install puts the registry copy back). It must refuse the package with
/// the lock, package.json and `.socket/vendor` untouched, and the untouched
/// lock still frozen-installs. A caret range, what `pnpm add` writes, is
/// the control: it vendors, and a fresh checkout's frozen offline install
/// lands the patched bytes.
#[test]
fn pnpm_vendor_refuses_a_specifier_pnpm_would_not_override() {
    if !has_corepack_pm(PNPM_PRIMARY) {
        println!("SKIP: `corepack {PNPM_PRIMARY}` unavailable");
        return;
    }
    let pm = PNPM_PRIMARY;
    let tarball_url = format!("https://registry.npmjs.org/{DEP}/-/{DEP}-{DEP_VERSION}.tgz");
    let alias = format!("npm:{DEP}@{DEP_VERSION}");
    let caret = format!("^{DEP_VERSION}");
    let purl = format!("pkg:npm/{DEP}@{DEP_VERSION}");

    for (spec, overridden) in [
        ("latest", false),
        (tarball_url.as_str(), false),
        (alias.as_str(), false),
        (caret.as_str(), true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let pkg_doc = serde_json::json!({
            "name": "declared-by",
            "version": "0.0.0",
            "private": true,
            "dependencies": { DEP: spec },
        });
        let pkg_before = format!("{}\n", serde_json::to_string_pretty(&pkg_doc).unwrap());
        std::fs::write(proj.join("package.json"), &pkg_before).unwrap();

        let store = tmp.path().join("pnpm-store");
        let install = corepack(
            &proj,
            pm,
            &["install", "--store-dir", store.to_str().unwrap()],
        );
        if !install.status.success() {
            assert!(!pnpm_required(), "fixture install failed: {install:?}");
            println!("SKIP: fixture `pnpm install` failed: {install:?}");
            return;
        }
        let lock_path = proj.join("pnpm-lock.yaml");
        let lock_before = std::fs::read_to_string(&lock_path).unwrap();
        // pnpm quotes a specifier that starts with a YAML indicator.
        let locked = |quote: &str| {
            format!("        specifier: {quote}{spec}{quote}\n        version: {DEP_VERSION}\n")
        };
        assert!(
            lock_before.contains(&locked("")) || lock_before.contains(&locked("'")),
            "`{spec}`: pnpm locks {DEP}@{DEP_VERSION} under the declared specifier:\n{lock_before}"
        );

        let installed = proj.join("node_modules").join(DEP).join("index.js");
        let orig = std::fs::read(&installed)
            .unwrap_or_else(|e| panic!("`{spec}`: installed {}: {e}", installed.display()));
        let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
        stage_patch(&proj, &purl, "package/index.js", &orig, &patched);
        let cwd = proj.to_str().unwrap();

        let (code, stdout, stderr) =
            run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
        let env = parse_envelope(&stdout);
        let fresh = tmp.path().join("fresh");
        std::fs::create_dir_all(&fresh).unwrap();

        if overridden {
            assert_eq!(
                code, 0,
                "`{spec}`: a range vendors.\n{env}\nstderr:\n{stderr}"
            );
            assert_eq!(env["summary"]["applied"], 1, "`{spec}`: {env}");
            for file in ["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"] {
                if proj.join(file).exists() {
                    std::fs::copy(proj.join(file), fresh.join(file)).unwrap();
                }
            }
            common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
            let fresh_store = tmp.path().join("fresh-pnpm-store");
            let ci = corepack(
                &fresh,
                pm,
                &[
                    "install",
                    "--frozen-lockfile",
                    "--offline",
                    "--store-dir",
                    fresh_store.to_str().unwrap(),
                ],
            );
            assert!(
                ci.status.success(),
                "`{spec}`: fresh frozen offline install of the vendored lock.\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&ci.stdout),
                String::from_utf8_lossy(&ci.stderr),
            );
            assert_eq!(
                std::fs::read(fresh.join("node_modules").join(DEP).join("index.js")).unwrap(),
                patched,
                "`{spec}`: the fresh checkout installs the patched bytes"
            );
            continue;
        }

        assert_ne!(code, 0, "`{spec}`: the refusal fails the run.\n{env}");
        assert_eq!(
            env["summary"]["applied"], 0,
            "`{spec}`: a specifier pnpm would not override must not vendor.\n{env}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("vendor_lock_entry_unsupported")
                && stdout.contains(&format!("through the specifier `{spec}`")),
            "`{spec}`: the refusal names the specifier: {env}"
        );
        assert_eq!(
            std::fs::read_to_string(&lock_path).unwrap(),
            lock_before,
            "`{spec}`: lock untouched"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("package.json")).unwrap(),
            pkg_before,
            "`{spec}`: package.json untouched"
        );
        assert!(
            !proj.join("pnpm-workspace.yaml").exists(),
            "`{spec}`: no workspace file is created"
        );
        assert!(
            !proj.join(format!(".socket/vendor/npm/{UUID}")).exists(),
            "`{spec}`: a refused vendor leaves no artifact"
        );

        // The untouched lock still frozen-installs from a fresh checkout.
        for file in ["package.json", "pnpm-lock.yaml"] {
            std::fs::copy(proj.join(file), fresh.join(file)).unwrap();
        }
        let ci = corepack(
            &fresh,
            pm,
            &[
                "install",
                "--frozen-lockfile",
                "--store-dir",
                store.to_str().unwrap(),
            ],
        );
        assert!(
            ci.status.success(),
            "`{spec}`: fresh frozen install of the untouched lock.\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&ci.stdout),
            String::from_utf8_lossy(&ci.stderr),
        );
    }
}

/// #1597: pnpm 10.34.2+ matches build approvals against the id it installs
/// a package as, and the vendored copy installs as
/// `sp-build@file:.socket/vendor/npm/<uuid>/…`. A name-keyed approval used
/// to stop applying after vendoring: pnpm 10 skipped the approved
/// `postinstall`, pnpm 11 (strictDepBuilds) failed every frozen install
/// with ERR_PNPM_IGNORED_BUILDS. Vendoring now carries the approval to the
/// vendored key: a fresh frozen offline install of the committed files
/// lands the patched bytes AND runs the script, and `vendor --revert`
/// byte-restores the workspace file. pnpm 10.30 and 11.5.2 (which refuse
/// a `file:` key with ERR_PNPM_INVALID_VERSION_UNION and still match the
/// name) get no key, and their script runs too.
#[tokio::test(flavor = "multi_thread")]
async fn pnpm_vendor_keeps_approved_build_scripts_running() {
    for (pm, approval, carried) in [
        (PNPM_TERTIARY, "allowBuilds:\n  sp-build: true\n", true),
        (PNPM_PRIMARY, "onlyBuiltDependencies:\n  - sp-build\n", true),
        (
            "pnpm@10.30.0",
            "onlyBuiltDependencies:\n  - sp-build\n",
            false,
        ),
        // 11.5.3 is where the id matching landed (10.34.2 is its backport);
        // 11.5.2 still refuses a `file:` key.
        ("pnpm@11.5.3", "allowBuilds:\n  sp-build: true\n", true),
        ("pnpm@11.5.2", "allowBuilds:\n  sp-build: true\n", false),
    ] {
        if !has_corepack_pm(pm) {
            println!("SKIP: `corepack {pm}` unavailable");
            continue;
        }
        run_build_approval_capstone(pm, approval, carried).await;
    }
}

async fn run_build_approval_capstone(pm: &str, approval: &str, carried: bool) {
    const NAME: &str = "sp-build";
    let original: &[u8] = b"module.exports = 'orig';\n";
    let patched: Vec<u8> = [MARKER.as_bytes(), original].concat();
    let manifest = serde_json::json!({
        "name": NAME, "version": "1.0.0", "main": "index.js",
        "scripts": {"postinstall": "node post.js"},
    });
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    for (file, bytes) in [
        ("package.json", manifest.to_string().into_bytes()),
        ("index.js", original.to_vec()),
        (
            "post.js",
            b"require('fs').writeFileSync('built.txt', 'built');\n".to_vec(),
        ),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, format!("package/{file}"), bytes.as_slice())
            .unwrap();
    }
    let tgz = builder.into_inner().unwrap().finish().unwrap();

    let server = MockServer::start().await;
    let route = format!("/{NAME}/-/{NAME}-1.0.0.tgz");
    let mut record = manifest.clone();
    record["dist"] = serde_json::json!({
        "tarball": format!("{}{route}", server.uri()),
        "integrity": format!("sha512-{}", b64(&sha2::Sha512::digest(&tgz))),
    });
    let packument = serde_json::json!({
        "name": NAME, "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": record},
    });
    Mock::given(method("GET"))
        .and(path(route.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tgz))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{NAME}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(packument))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("package.json"),
        format!(
            "{{\"name\":\"approvals\",\"version\":\"0.0.0\",\"private\":true,\
             \"dependencies\":{{\"{NAME}\":\"1.0.0\"}}}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        proj.join(".npmrc"),
        format!("registry={}/\nfetch-retries=0\n", server.uri()),
    )
    .unwrap();
    let ws_before = format!("packages:\n  - '.'\nminimumReleaseAge: 0\n{approval}");
    std::fs::write(proj.join("pnpm-workspace.yaml"), &ws_before).unwrap();

    let store = tmp.path().join("pnpm-store");
    let install = corepack(
        &proj,
        pm,
        &["install", "--store-dir", store.to_str().unwrap()],
    );
    assert!(
        install.status.success(),
        "{pm} fixture install: {install:?}"
    );
    let built = |root: &Path| root.join("node_modules").join(NAME).join("built.txt");
    assert!(built(&proj).exists(), "{pm}: the approved script ran");
    let lock_before = std::fs::read_to_string(proj.join("pnpm-lock.yaml")).unwrap();

    let purl = format!("pkg:npm/{NAME}@1.0.0");
    stage_patch(&proj, &purl, "package/index.js", original, &patched);
    let cwd = proj.to_str().unwrap();
    let (code, stdout, stderr) =
        run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
    assert_eq!(code, 0, "{pm} vendor failed.\n{stdout}\n{stderr}");
    let env = parse_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    let ws_after = std::fs::read_to_string(proj.join("pnpm-workspace.yaml")).unwrap();
    assert_eq!(
        ws_after.contains(&format!(
            "{NAME}@file:.socket/vendor/npm/{UUID}/{NAME}-1.0.0.tgz"
        )),
        carried,
        "{pm}: the approval is carried to the vendored key iff pnpm reads it:\n{ws_after}"
    );
    assert!(
        !stdout.contains("vendor_pnpm_build_approval_lost"),
        "{pm}: the installed pnpm is known, so nothing is lost:\n{stdout}"
    );

    // Fresh checkout of the committable files: empty store, no registry.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    for file in ["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"] {
        std::fs::copy(proj.join(file), fresh.join(file)).unwrap();
    }
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    std::fs::write(fresh.join(".npmrc"), "registry=http://127.0.0.1:1/\n").unwrap();
    let fresh_store = tmp.path().join("fresh-pnpm-store");
    let ci = corepack(
        &fresh,
        pm,
        &[
            "install",
            "--frozen-lockfile",
            "--offline",
            "--store-dir",
            fresh_store.to_str().unwrap(),
        ],
    );
    assert!(
        ci.status.success(),
        "{pm}: fresh frozen install must keep the approval.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert_eq!(
        std::fs::read(fresh.join("node_modules").join(NAME).join("index.js")).unwrap(),
        patched,
        "{pm}: the patched bytes are installed"
    );
    assert!(
        built(&fresh).exists(),
        "{pm}: the approved postinstall still runs on the vendored copy"
    );

    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--revert", "--json", "--cwd", cwd]);
    assert_eq!(code, 0, "{pm} revert failed.\n{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(proj.join("pnpm-workspace.yaml")).unwrap(),
        ws_before,
        "{pm}: workspace file byte-restored"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("pnpm-lock.yaml")).unwrap(),
        lock_before
    );
}

// ── package.json after `pnpm update` (#2756) ──────────────────────────

/// The uuid of a newer patch of the same release.
const NEWER_UUID: &str = "2b3c4d5e-6f7a-4b2c-9d3e-123456789abc";

/// A project of real pnpm that declares `left-pad` as `^1.3.0` in
/// `manifest_dir` (the root, or a workspace member), vendored under
/// [`UUID`], after `pnpm update`. pnpm 8 to 10 then save the override's
/// target as that dependency's specifier, so `package.json` installs from
/// the vendored tarball by its path; pnpm 11 and later leave the line
/// alone, and the rows below hold for them as well.
struct UpdatedProject {
    proj: PathBuf,
    store: String,
    pm: String,
    /// The `package.json` that declares the dependency.
    manifest: PathBuf,
}

impl UpdatedProject {
    fn build(pm: &str, tmp: &Path, member: Option<&str>) -> Option<Self> {
        if !has_corepack_pm(pm) {
            println!("SKIP: {pm} unavailable");
            return None;
        }
        let proj = tmp.join("proj");
        let dependency = "\"dependencies\":{\"left-pad\":\"^1.3.0\"}";
        let manifest = match member {
            None => {
                std::fs::create_dir_all(&proj).unwrap();
                std::fs::write(
                    proj.join("package.json"),
                    format!(
                        "{{\"name\":\"fx\",\"version\":\"1.0.0\",\"private\":true,{dependency}}}\n"
                    ),
                )
                .unwrap();
                proj.join("package.json")
            }
            Some(dir) => {
                std::fs::create_dir_all(proj.join(dir)).unwrap();
                std::fs::write(
                    proj.join("package.json"),
                    "{\"name\":\"fx\",\"version\":\"1.0.0\",\"private\":true}\n",
                )
                .unwrap();
                std::fs::write(
                    proj.join("pnpm-workspace.yaml"),
                    "packages:\n  - 'packages/*'\n",
                )
                .unwrap();
                std::fs::write(
                    proj.join(dir).join("package.json"),
                    format!("{{\"name\":\"app\",\"version\":\"1.0.0\",\"private\":true,{dependency}}}\n"),
                )
                .unwrap();
                proj.join(dir).join("package.json")
            }
        };
        let project = Self {
            store: tmp.join("store").to_str().unwrap().to_string(),
            pm: pm.to_string(),
            proj,
            manifest,
        };
        let install = project.pnpm(&["install"]);
        assert!(install.status.success(), "pnpm install: {install:?}");
        let index = project.installed_index();
        let orig = std::fs::read(&index).unwrap();
        let patched: Vec<u8> = [MARKER.as_bytes(), orig.as_slice()].concat();
        stage_patch(
            &project.proj,
            "pkg:npm/left-pad@1.3.0",
            "package/index.js",
            &orig,
            &patched,
        );
        let (code, stdout, stderr) = project.socket(&["vendor", "--json", "--offline"]);
        assert_eq!(code, 0, "vendor:\n{stdout}\n{stderr}");
        let update = project.pnpm(&["update", "-r"]);
        assert!(update.status.success(), "pnpm update: {update:?}");
        println!(
            "{pm}: after `pnpm update` the dependency reads `{}`",
            project.declared()
        );
        Some(project)
    }

    fn pnpm(&self, args: &[&str]) -> Output {
        let mut all = args.to_vec();
        all.extend(["--ignore-scripts", "--store-dir", &self.store]);
        corepack(&self.proj, &self.pm, &all)
    }

    fn socket(&self, args: &[&str]) -> (i32, String, String) {
        let mut all = args.to_vec();
        all.extend(["--cwd", self.proj.to_str().unwrap()]);
        run_socket(&self.proj, &all)
    }

    fn installed_index(&self) -> PathBuf {
        self.manifest
            .parent()
            .unwrap()
            .join("node_modules/left-pad/index.js")
    }

    /// The dependency's value in the `package.json` that declares it.
    fn declared(&self) -> String {
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&self.manifest).unwrap()).unwrap();
        doc["dependencies"]["left-pad"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// A fresh `pnpm install --frozen-lockfile` from the committed files
    /// must succeed after `after` reported success; returns whether the
    /// copy it installs carries the patch.
    fn assert_installs(&self, after: &str) -> bool {
        for dir in [self.proj.as_path(), self.manifest.parent().unwrap()] {
            let _ = std::fs::remove_dir_all(dir.join("node_modules"));
        }
        let install = self.pnpm(&["install", "--frozen-lockfile"]);
        assert!(
            install.status.success(),
            "`pnpm install --frozen-lockfile` fails after {after} reported success.\n{}: {}\n{}{}",
            self.manifest.display(),
            std::fs::read_to_string(&self.manifest).unwrap(),
            String::from_utf8_lossy(&install.stdout),
            String::from_utf8_lossy(&install.stderr),
        );
        std::fs::read(self.installed_index())
            .unwrap()
            .starts_with(MARKER.as_bytes())
    }
}

/// Each undo, run after `pnpm update`, puts the dependency line back to
/// the range it declared before vendoring and leaves a project pnpm
/// installs, with the upstream release.
fn run_undo_after_pnpm_update(pm: &str, member: Option<&str>) {
    let undos: [&[&str]; 3] = [
        &["vendor", "--revert", "--json"],
        &["rollback", "--yes", "--json", "--offline"],
        &["remove", "pkg:npm/left-pad@1.3.0", "--yes", "--json"],
    ];
    for undo in undos {
        let tmp = tempfile::tempdir().unwrap();
        let Some(project) = UpdatedProject::build(pm, tmp.path(), member) else {
            return;
        };
        let (code, stdout, stderr) = project.socket(undo);
        assert_eq!(code, 0, "{undo:?}:\n{stdout}\n{stderr}");
        assert_eq!(parse_envelope(&stdout)["status"], "success", "{undo:?}");
        let patched = project.assert_installs(&format!("`{}`", undo.join(" ")));
        assert!(!patched, "{undo:?}: the upstream release is installed");
        assert_eq!(
            project.declared(),
            "^1.3.0",
            "{undo:?}: the dependency declares its range again"
        );
        assert!(
            !project.proj.join(".socket/vendor").exists(),
            "{undo:?}: the artifact is gone"
        );
    }
}

/// A newer patch of the release, vendored after `pnpm update`, leaves a
/// project pnpm installs, with the newer patch, and nothing naming the
/// replaced tarball.
fn run_newer_patch_after_pnpm_update(pm: &str, member: Option<&str>) {
    let tmp = tempfile::tempdir().unwrap();
    let Some(project) = UpdatedProject::build(pm, tmp.path(), member) else {
        return;
    };
    let saved = project.declared() != "^1.3.0";
    // The newer patch: the same record under a new uuid.
    let manifest = project.proj.join(".socket/manifest.json");
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, text.replace(UUID, NEWER_UUID)).unwrap();
    let (code, stdout, stderr) = project.socket(&["vendor", "--json", "--offline"]);
    assert_eq!(code, 0, "vendor:\n{stdout}\n{stderr}");
    let env = parse_envelope(&stdout);
    assert_eq!(env["status"], "success");
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    let patched = project.assert_installs("`vendor` with a newer patch");
    assert!(patched, "the newer patch is installed");
    assert!(
        !project.proj.join(".socket/vendor/npm").join(UUID).exists(),
        "the replaced patch's directory is swept"
    );
    let declared = project.declared();
    assert!(
        !declared.contains(UUID),
        "the dependency no longer names the swept tarball: {declared}"
    );
    assert_eq!(
        declared.contains(NEWER_UUID),
        saved,
        "a saved path moves to the newer tarball; a declared range stays: {declared}"
    );

    // The undo of the newer patch still has the range to put back.
    let (code, stdout, stderr) = project.socket(&["vendor", "--revert", "--json"]);
    assert_eq!(code, 0, "revert:\n{stdout}\n{stderr}");
    assert_eq!(project.declared(), "^1.3.0");
    let patched = project.assert_installs("`vendor --revert` of the newer patch");
    assert!(!patched, "the upstream release is installed");
}

#[test]
fn pnpm_undo_after_pnpm_update_leaves_an_installable_project() {
    run_undo_after_pnpm_update(PNPM_PRIMARY, None);
}

#[test]
fn pnpm9_undo_after_pnpm_update_leaves_an_installable_project() {
    run_undo_after_pnpm_update(PNPM_SECONDARY, None);
}

/// pnpm 8 saves the tarball's absolute path, beside a 6.0 lock.
#[test]
fn pnpm8_undo_after_pnpm_update_leaves_an_installable_project() {
    run_undo_after_pnpm_update(PNPM_LEGACY_8, None);
}

#[test]
fn pnpm8_newer_patch_after_pnpm_update_leaves_an_installable_project() {
    run_newer_patch_after_pnpm_update(PNPM_LEGACY_8, None);
}

#[test]
fn pnpm_undo_after_pnpm_update_restores_a_workspace_members_dependency() {
    run_undo_after_pnpm_update(PNPM_PRIMARY, Some("packages/app"));
}

#[test]
fn pnpm_newer_patch_after_pnpm_update_leaves_an_installable_project() {
    run_newer_patch_after_pnpm_update(PNPM_PRIMARY, None);
}

#[test]
fn pnpm9_newer_patch_after_pnpm_update_leaves_an_installable_project() {
    run_newer_patch_after_pnpm_update(PNPM_SECONDARY, None);
}

#[test]
fn pnpm_newer_patch_after_pnpm_update_moves_a_workspace_members_dependency() {
    run_newer_patch_after_pnpm_update(PNPM_PRIMARY, Some("packages/app"));
}
