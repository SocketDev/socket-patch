#![cfg(unix)]
//! Real-Python capstone e2e for `socket-patch vendor` — the committability
//! proofs for BOTH pypi wiring flavors:
//!
//! * **uv project** (`uv.lock` present): paired `[tool.uv.sources]` pyproject
//!   entry + surgical uv.lock rewrite. Proofs: `uv lock --check` passes,
//!   plain `uv sync` leaves the lock byte-identical AND installs the patched
//!   wheel, and a fresh checkout (pyproject + uv.lock + .socket only) with an
//!   EMPTY UV_CACHE_DIR installs via `uv sync --frozen --offline`.
//! * **requirements.txt** (pip / `uv pip`): the exact pin line becomes
//!   `./<wheel> --hash=sha256:<hex>  # socket-patch vendor: …`. Proofs: a
//!   fresh checkout (requirements.txt + .socket only) installs with
//!   `pip install --no-index -r requirements.txt` FROM THE PROJECT ROOT
//!   (both tools resolve bare paths against the CWD — spike claim 3), and
//!   the same wheel installs via `uv pip install --no-index -r`.
//!
//! The requirements flavor also ends with the manifest-less VEX steps
//! (`vex_pipenv_pip_steps`) over the installed fresh checkout: manifest
//! deleted, ledgers deleted, `--offline` (`record_unavailable`, zero
//! requests), the pin reverted to the registry (`vendor_unwired`,
//! `--no-verify` too) and `apply --vex`.
//!
//! Both flavors finish with the revert proof: pyproject/uv.lock/
//! requirements.txt byte-identical to the pre-vendor snapshots and
//! `.socket/vendor/` gone.
//!
//! The uv flavor also has a `get <uuid> --mode vendored` twin (v3.6): the
//! SAME vendor engine driven through get's uuid path against a wiremock
//! `view/{uuid}` (record + inline blob content served by the API instead of
//! a locally staged manifest/blob), ending in the same fresh-checkout
//! frozen-offline proof.
//!
//! Network is used for fixture setup only (installing six==1.16.0); the
//! vendor runs are `--offline` against a locally staged blob, and the
//! fresh-checkout installs are `--no-index` / `--offline` with empty caches.
//!
//! Skips (println) when python3/uv are missing or the fixture install cannot
//! reach PyPI; all assertions after that are hard. uv discovery tries PATH
//! then `~/.local/bin/uv`.
//!
//! Manifest-less VEX: both uv capstones end in the shared matrix
//! (`vex_e2e_common/uv.rs` [`uv_vex::manifestless_matrix`]) over their fresh
//! checkout — `.socket/manifest.json` deleted, `vex` attests `(vendored)`
//! with and without the ledgers, `record_unavailable` offline with zero
//! requests, embedded `apply --vex` / `vendor --vex`, and NOT attested once
//! the pair is reverted with the ledger + wheel left behind. The `#[ignore]`d
//! `vendored_uv_*` lanes drive every other uv lock shape (constraints,
//! transitive override, script lock, pylock via `uv export` / `uv pip
//! compile` / `pip lock`) end to end with the uv under test.
//!
//! uv release for the uv tests: `SOCKET_PATCH_UV_E2E_BIN` / `_VERSION` /
//! `_PYTHON` / `_REQUIRED` (`scripts/uv-vex-matrix.sh` runs every uv 0.N
//! line); the two capstones need `uv lock --check` and report `n/a` on
//! older releases, whose lanes run in the `vendored_uv_*` tests. The pip
//! capstones below keep their own `uv` discovery.

#[path = "common/mod.rs"]
mod common;
use common::{binary, git_sha256, hermetic, hermetic_command};

#[path = "prebuilt_common/mod.rs"]
mod prebuilt_common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use common::cache_env;
#[path = "vex_e2e_common/uv.rs"]
mod uv_vex;
#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;
#[path = "vex_pipenv_pip_steps/mod.rs"]
mod vex_pipenv_pip_steps;

const UUID: &str = "4d5e6f70-8192-4a1b-8c2d-0123456789ab";
const PURL: &str = "pkg:pypi/six@1.16.0";
/// Org slug the get twin passes on the argv (and the view mock's path).
const ORG: &str = "test-org";
/// Appended to the installed `six.py` by the synthetic patch.
const PATCH_SUFFIX: &str = "\n# SOCKET-PATCHED\nSOCKET_PATCHED = 1\n";
/// The staged record's advisory (what the manifest-less VEX must attest).
const VEX_VULNS: &[(&str, &[&str])] = &[("GHSA-vend-pypi-real", &["CVE-2024-88888"])];

/// The manifest-less VEX steps over the installed fresh checkout `fresh`
/// of the vendored requirements project (records served by a mock patch
/// API: the staged patch's `six.py` afterHash + advisory), `original`
/// being the registry requirements the revert step restores.
fn manifestless_vex(fresh: &Path, what: &str, patched: &[u8], original: &[u8]) {
    manifestless_vex_reverting(fresh, what, patched, &|p: &Path| {
        std::fs::write(p.join("requirements.txt"), original).unwrap()
    });
}

/// [`manifestless_vex`] for a wiring that `revert` un-does (the vendor line
/// may sit in a `-r` include rather than the root file).
fn manifestless_vex_reverting(
    fresh: &Path,
    what: &str,
    patched: &[u8],
    revert: &(dyn Fn(&Path) + Sync),
) {
    let view =
        vex_e2e_common::patch_view(UUID, PURL, &[("six.py", &git_sha256(patched))], VEX_VULNS);
    vex_pipenv_pip_steps::run_manifestless_steps(&vex_pipenv_pip_steps::Steps {
        what: what.to_string(),
        project: fresh,
        purl: PURL,
        uuid: UUID,
        marker: vex_e2e_common::Marker::Vendored,
        vulns: Some(VEX_VULNS),
        records: vex_pipenv_pip_steps::Records::Mock(vec![(UUID.to_string(), view)]),
        patch_server_url: None,
        product: "pkg:pypi/app@0.1.0",
        revert,
        envs: Vec::new(),
        on_step: None,
        expect_verified: true,
    });
}

/// Oracle: prints `1` iff the patched module is the one imported.
const ORACLE: &str = "import six; print(six.SOCKET_PATCHED)";

// ── self-contained helpers ────────────────────────────────────────────

/// Run socket-patch in the hermetic environment (`tests/common/hermetic.rs`)
/// with `VIRTUAL_ENV` and `UV_PROJECT_ENVIRONMENT` removed: both are
/// python-crawler discovery inputs that must not leak from the developer's
/// shell, and `bake_leak_guards` sets the latter in this process.
fn run_socket(cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let mut cmd = hermetic_command(&binary());
    hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv, hermetic::Extra::Pdm]);
    cmd.current_dir(cwd);
    let _fixture = prebuilt_common::prepare_command(&mut cmd, cwd, args, &[]);
    let out = cmd.output().expect("failed to run socket-patch binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Resolve a Python interpreter (mirrors the core crawler's probe order).
fn find_python() -> Option<&'static str> {
    for cmd in ["python3", "python"] {
        let mut probe = Command::new(cmd);
        probe
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // Isolated so a pyenv shim resolves the same way here as in the
        // fixture installs below (probe and install must not disagree).
        cache_env::isolate(&mut probe);
        let ok = probe.status().map(|s| s.success()).unwrap_or(false);
        if ok {
            return Some(cmd);
        }
    }
    None
}

/// The uv under test for the two uv capstones (`SOCKET_PATCH_UV_E2E_*`,
/// else PATH / `~/.local/bin/uv`), plus the `UV_PYTHON` pin to pass it.
/// `None` after printing why (a skip, or `n/a` for a release without `uv
/// lock --check`); panics under `SOCKET_PATCH_UV_E2E_REQUIRED` when uv is
/// missing.
fn capstone_uv(tag: &str) -> Option<(PathBuf, Option<String>)> {
    let uv = match uv_vex::uv_under_test() {
        Ok(uv) => uv,
        Err(why) => {
            uv_vex::skip(&format!("e2e_vendor_pypi_build({tag})"), &why);
            return None;
        }
    };
    if !uv.help_has(&["lock"], "--check") {
        println!(
            "UV-VEX uv={} mode=vendored lane=project({}) step=all result=n/a (no `uv lock \
             --check`; the vendored_uv_project lane covers this release)",
            uv.version,
            if tag == "uv" { "vendor" } else { "get-uuid" }
        );
        return None;
    }
    let python = uv.python.as_ref().map(|p| p.display().to_string());
    Some((uv.exe, python))
}

/// Resolve `uv`: PATH first, then `~/.local/bin/uv` (the standalone
/// installer's default location).
fn find_uv() -> Option<PathBuf> {
    let mut probe = Command::new("uv");
    probe
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cache_env::isolate(&mut probe);
    let on_path = probe.status().map(|s| s.success()).unwrap_or(false);
    if on_path {
        return Some(PathBuf::from("uv"));
    }
    let home = std::env::var_os("HOME")?;
    let candidate = Path::new(&home).join(".local/bin/uv");
    candidate.is_file().then_some(candidate)
}

/// Run a toolchain command with ambient python/uv/pip env scrubbed —
/// `PYTHON*` (a `PYTHONPATH` shadow hijacks the marker oracle), `UV_*`
/// (`UV_PROJECT_ENVIRONMENT` moves the venv away from `.venv`), `PIP_*`,
/// and `VIRTUAL_ENV` are all toolchain behavior inputs and must not leak
/// from the developer's shell. Scrub BEFORE seeding the explicit env — the
/// last env call wins.
///
/// Cache isolation goes in the middle. The uv half of this file always passed
/// an explicit `UV_CACHE_DIR`; the pip half passed an empty env slice, so pip
/// used the developer's own cache. [`cache_env::isolate`] gives both halves a
/// sandboxed default, and the explicit per-test `UV_CACHE_DIR` — including
/// the deliberately EMPTY one the fresh-checkout proof relies on — still wins
/// because it is applied last.
fn tool(exe: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(exe);
    cmd.args(args).current_dir(cwd);
    for (k, _) in std::env::vars_os() {
        let name = k.to_string_lossy();
        if name.starts_with("PYTHON") || name.starts_with("UV_") || name.starts_with("PIP_") {
            cmd.env_remove(&k);
        }
    }
    cmd.env_remove("VIRTUAL_ENV");
    cache_env::isolate(&mut cmd);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", exe.display()))
}

fn assert_tool_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (exit {:?}).\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Locate `<venv>/lib/python3.X/site-packages` (PEP-405 Unix layout).
fn site_packages(venv: &Path) -> PathBuf {
    let lib = venv.join("lib");
    for entry in std::fs::read_dir(&lib)
        .unwrap_or_else(|e| panic!("venv lib dir at {}: {e}", lib.display()))
        .flatten()
    {
        let sp = entry.path().join("site-packages");
        if sp.is_dir() {
            return sp;
        }
    }
    panic!("no site-packages under {}", lib.display());
}

/// Stage the synthetic patch (manifest + blob) for the installed `six.py`,
/// returning the patched bytes. pypi manifest file keys are
/// site-packages-relative.
fn stage_patch(proj: &Path, installed_six: &Path) -> Vec<u8> {
    let orig = std::fs::read(installed_six).expect("installed six.py");
    assert!(
        !orig.ends_with(PATCH_SUFFIX.as_bytes()),
        "pristine install must not carry the marker"
    );
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    let socket = proj.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let manifest = serde_json::json!({
        "patches": { PURL: {
            "uuid": UUID,
            "exportedAt": "2026-01-01T00:00:00Z",
            "files": { "six.py": {
                "beforeHash": git_sha256(&orig),
                "afterHash": git_sha256(&patched),
            }},
            "vulnerabilities": { "GHSA-vend-pypi-real": {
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
    std::fs::write(socket.join("blobs").join(git_sha256(&patched)), &patched).unwrap();
    patched
}

fn parse_envelope(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout)
        .unwrap_or_else(|e| panic!("vendor --json output is not JSON: {e}\nstdout:\n{stdout}"))
}

/// Assert the envelope reports exactly one applied vendor for [`PURL`].
fn assert_vendored_applied(env: &serde_json::Value) {
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["summary"]["applied"], 1, "one package vendored: {env}");
    assert_eq!(env["summary"]["failed"], 0, "no failures: {env}");
    assert!(
        env["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "applied" && e["purl"] == PURL),
        "expected an applied event for {PURL}: {env}"
    );
}

/// Which CLI front door vendors the patch. Both land on the SAME vendor
/// engine by construction (v3.6): `vendor` consumes the locally staged
/// `.socket/` manifest + blob fully offline, while `get <uuid> --mode
/// vendored` fetches the record from the mocked API (the uuid path is
/// exempt from installed narrowing, so only the `view/{uuid}` route is
/// needed), records it in the vendor ledger (detached entry, no manifest),
/// and stages patch content in memory
/// — `.socket/blobs` must stay absent. `--vendor-source build` keeps the
/// get flow off the vendoring service (no grant/tarball mocks needed).
enum VendorDriver<'a> {
    VendorOffline,
    GetUuidVendored { api_url: &'a str },
}

/// The vendoring invocation of the capstones, parameterized by `driver`.
fn run_vendored(driver: &VendorDriver<'_>, proj: &Path) -> (i32, String, String) {
    match driver {
        VendorDriver::VendorOffline => run_socket(
            proj,
            &[
                "vendor",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        ),
        VendorDriver::GetUuidVendored { api_url } => run_socket(
            proj,
            &[
                "get",
                UUID,
                "--mode",
                "vendored",
                "--json",
                "--yes",
                "--api-url",
                api_url,
                "--api-token",
                "fake",
                "--org",
                ORG,
                "--vendor-source",
                "service",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        ),
    }
}

/// Mount `view/{UUID}` on the mock API: the patch record with REAL git-blob
/// hashes over the ACTUAL installed bytes plus inline base64 `blobContent`,
/// so `get --mode vendored` both records the patch in the vendor ledger and stages the
/// after-bytes in memory (nothing is staged locally). The purl is the
/// suite's bare (unqualified) spelling and the file key is
/// site-packages-relative — exactly what [`stage_patch`]'s manifest carries.
async fn mount_view_mock(server: &MockServer, before: &[u8], after: &[u8]) {
    use base64::Engine as _;
    let blob_b64 = base64::engine::general_purpose::STANDARD.encode(after);
    let view = serde_json::json!({
        "uuid": UUID,
        "purl": PURL,
        "publishedAt": "2026-01-01T00:00:00Z",
        "files": { "six.py": {
            "beforeHash": git_sha256(before),
            "afterHash": git_sha256(after),
            "blobContent": blob_b64,
        }},
        "vulnerabilities": { "GHSA-vend-pypi-real": {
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

/// REAL uv fixture: write the six==1.16.0 pyproject, `uv lock`, `uv sync`
/// (network allowed here only). Returns false after printing the suite's
/// SKIP line — `tag` names the calling test — when PyPI is unreachable.
fn setup_uv_six_project(uv: &Path, proj: &Path, cache_env: &[(&str, &str)], tag: &str) -> bool {
    std::fs::write(
        proj.join("pyproject.toml"),
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\"]\n",
    )
    .unwrap();
    let lock = tool(uv, proj, &["lock", "-q"], cache_env);
    if !lock.status.success() {
        println!(
            "SKIP e2e_vendor_pypi_build({tag}): `uv lock` failed (PyPI unreachable?):\n{}",
            String::from_utf8_lossy(&lock.stderr)
        );
        return false;
    }
    let sync = tool(uv, proj, &["sync", "-q"], cache_env);
    if !sync.status.success() {
        println!(
            "SKIP e2e_vendor_pypi_build({tag}): `uv sync` failed (PyPI unreachable?):\n{}",
            String::from_utf8_lossy(&sync.stderr)
        );
        return false;
    }
    true
}

/// FRESH-CHECKOUT PROOF: pyproject + uv.lock + `.socket/` only travel to a
/// new dir; with an EMPTY UV_CACHE_DIR, `uv sync --frozen --offline` must
/// install the PATCHED six and leave uv.lock byte-identical to `lock_wired`
/// (spike claim 3).
fn assert_fresh_checkout_frozen_offline(
    uv: &Path,
    tmp: &Path,
    proj: &Path,
    lock_wired: &[u8],
    python: Option<&str>,
) {
    let fresh = tmp.join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(proj.join("pyproject.toml"), fresh.join("pyproject.toml")).unwrap();
    std::fs::copy(proj.join("uv.lock"), fresh.join("uv.lock")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));

    let fresh_cache = tmp.join("fresh-uv-cache");
    let mut fresh_env: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", fresh_cache.to_str().unwrap())];
    if let Some(py) = python {
        fresh_env.push(("UV_PYTHON", py));
    }
    let frozen = tool(
        uv,
        &fresh,
        &["sync", "--frozen", "--offline", "-q"],
        &fresh_env,
    );
    assert_tool_ok(
        &frozen,
        "fresh-checkout `uv sync --frozen --offline` (empty cache)",
    );
    assert_eq!(
        python_oracle(&fresh.join(".venv"), &fresh),
        "1",
        "fresh checkout must import the PATCHED six"
    );
    assert_eq!(
        std::fs::read(fresh.join("uv.lock")).unwrap(),
        lock_wired,
        "the frozen offline sync must leave uv.lock byte-identical"
    );
}

/// The single `.whl` inside the uuid dir (PEP 427 name derived from the
/// installed dist's WHEEL tags — don't hardcode the tag compression).
fn vendored_wheel(proj: &Path) -> PathBuf {
    let uuid_dir = proj.join(format!(".socket/vendor/pypi/{UUID}"));
    let wheels: Vec<PathBuf> = std::fs::read_dir(&uuid_dir)
        .unwrap_or_else(|e| panic!("uuid dir {}: {e}", uuid_dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "whl"))
        .collect();
    assert_eq!(
        wheels.len(),
        1,
        "exactly one vendored wheel expected in {}: {wheels:?}",
        uuid_dir.display()
    );
    wheels[0].clone()
}

/// Run the venv python against the marker oracle; returns trimmed stdout.
fn python_oracle(venv: &Path, cwd: &Path) -> String {
    let out = tool(&venv.join("bin/python"), cwd, &["-c", ORACLE], &[]);
    assert_tool_ok(&out, "python marker oracle");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// RED guards for the `tool()` hermeticity scrub: bake the hostile ambient
/// values in so this suite fails deterministically if the leak returns.
/// `UV_PROJECT_ENVIRONMENT` must be scrubbed (or `uv sync` builds the venv
/// away from `.venv` and `site_packages` panics) and the `PYTHONPATH` shadow
/// `six` must be scrubbed (or the marker oracle imports the shadow and every
/// patched-wheel assert dies on AttributeError). Constant paths only — both
/// tests share this process's environment.
fn bake_leak_guards() {
    let shadow = std::env::temp_dir().join("socket-e2e-pypi-shadow");
    std::fs::create_dir_all(&shadow).unwrap();
    std::fs::write(
        shadow.join("six.py"),
        "# ambient shadow module - no SOCKET_PATCHED attr\n",
    )
    .unwrap();
    std::env::set_var("PYTHONPATH", &shadow);
    std::env::set_var(
        "UV_PROJECT_ENVIRONMENT",
        std::env::temp_dir().join("socket-e2e-uv-env-leak"),
    );
}

/// The shared manifest-less VEX matrix (`uv_vex::manifestless_matrix`) over
/// `<tmp>/fresh`, the fresh checkout [`assert_fresh_checkout_frozen_offline`]
/// just installed PATCHED: manifest deleted → attested `(vendored)`; ledgers
/// deleted → attested from the lock + the API record; `--offline` →
/// `record_unavailable`, zero requests; `apply --vex` / `vendor --vex`
/// manifest-less → attested; the pair reverted to `registry` (ledger + wheel
/// kept) and reinstalled pristine by uv → `vendor_unwired`, `--no-verify` too.
fn manifestless_vex_tail(
    uv: &Path,
    tmp: &Path,
    patched: &[u8],
    registry: &[(&str, &[u8])],
    python: Option<&str>,
    tag: &str,
) {
    use vex_e2e_common::{git_sha256, patch_view, strip_manifest, PatchApi, VexRun, VexVia};
    let fresh = tmp.join("fresh");
    strip_manifest(&fresh);
    let vulns: &[(&str, &[&str])] = &[("GHSA-vend-pypi-real", &["CVE-2024-88888"])];
    let api = PatchApi::start(vec![(
        UUID.to_string(),
        patch_view(UUID, PURL, &[("six.py", &git_sha256(patched))], vulns),
    )]);
    let registry: Vec<(String, Vec<u8>)> = registry
        .iter()
        .map(|(f, b)| (f.to_string(), b.to_vec()))
        .collect();
    let reinstall_cache = tmp.join("reinstall-uv-cache");
    let version = String::from_utf8_lossy(&tool(uv, tmp, &["--version"], &[]).stdout)
        .split_whitespace()
        .nth(1)
        .unwrap_or("?")
        .to_string();
    uv_vex::manifestless_matrix(
        &uv_vex::Matrix {
            fresh: &fresh,
            purl: PURL,
            uuid: UUID,
            mode: uv_vex::Mode::Vendored,
            vulns,
            api: &api,
            patch_server: None,
            embedded: vec![
                ("apply --vex", VexRun::offline().via(VexVia::Apply)),
                ("vendor --vex", VexRun::offline().via(VexVia::Vendor)),
            ],
            registry: &registry,
            reinstall_registry: &|dir: &Path| {
                let _ = std::fs::remove_dir_all(dir.join(".venv"));
                let mut env: Vec<(&str, &str)> =
                    vec![("UV_CACHE_DIR", reinstall_cache.to_str().unwrap())];
                if let Some(py) = python {
                    env.push(("UV_PYTHON", py));
                }
                let out = tool(uv, dir, &["sync", "--frozen", "-q"], &env);
                assert_tool_ok(&out, "registry reinstall of the reverted pair");
                let probe = tool(
                    &dir.join(".venv/bin/python"),
                    dir,
                    &["-c", "import six; print(getattr(six, 'SOCKET_PATCHED', 0))"],
                    &[],
                );
                assert_tool_ok(&probe, "pristine oracle");
                String::from_utf8_lossy(&probe.stdout).trim().to_string()
            },
        },
        &|step, result| {
            println!(
                "UV-VEX uv={version} mode=vendored lane=project({tag}) step={step} result={result}"
            )
        },
    );
}

// ── the uv lanes (every lock shape, uv under test) ─────────────────────

fn vendored_lane(lane: uv_vex::Lane) {
    const SUITE: &str = "e2e_vendor_pypi_build";
    match uv_vex::uv_under_test() {
        Ok(uv) => uv_vex::run_lane(SUITE, &uv, uv_vex::Mode::Vendored, lane),
        Err(why) => uv_vex::skip(SUITE, &why),
    }
}

#[test]
#[ignore = "real uv + PyPI; run with --ignored"]
fn vendored_uv_project_manifestless_vex() {
    vendored_lane(uv_vex::Lane::Project);
}

#[test]
#[ignore = "real uv + PyPI; run with --ignored"]
fn vendored_uv_constraints_manifestless_vex() {
    vendored_lane(uv_vex::Lane::Constraints);
}

#[test]
#[ignore = "real uv + PyPI; run with --ignored"]
fn vendored_uv_transitive_override_manifestless_vex() {
    vendored_lane(uv_vex::Lane::Transitive);
}

#[test]
#[ignore = "real uv + PyPI; run with --ignored"]
fn vendored_uv_script_lock_manifestless_vex() {
    vendored_lane(uv_vex::Lane::Script);
}

#[test]
#[ignore = "real uv + PyPI; run with --ignored"]
fn vendored_uv_export_pylock_manifestless_vex() {
    vendored_lane(uv_vex::Lane::ExportPylock);
}

#[test]
#[ignore = "real uv + PyPI; run with --ignored"]
fn vendored_uv_pip_compile_pylock_manifestless_vex() {
    vendored_lane(uv_vex::Lane::CompilePylock);
}

#[test]
#[ignore = "real uv + pip + PyPI; run with --ignored"]
fn vendored_pip_lock_pylock_manifestless_vex() {
    vendored_lane(uv_vex::Lane::PipLock);
}

// ── capstone 1: uv project flavor ─────────────────────────────────────

#[test]
#[serial_test::serial]
fn uv_vendor_fresh_checkout_frozen_offline_and_revert() {
    let Some((uv, python)) = capstone_uv("uv") else {
        return;
    };
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let cache = tmp.path().join("uv-cache");
    let mut cache_env: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", cache.to_str().unwrap())];
    if let Some(py) = python.as_deref() {
        cache_env.push(("UV_PYTHON", py));
    }

    // REAL fixture: pyproject + uv lock + uv sync (network allowed here).
    if !setup_uv_six_project(&uv, &proj, &cache_env, "uv") {
        return;
    }

    let venv = proj.join(".venv");
    let installed_six = site_packages(&venv).join("six.py");
    let patched = stage_patch(&proj, &installed_six);

    let pyproject_before = std::fs::read(proj.join("pyproject.toml")).unwrap();
    let uvlock_before = std::fs::read(proj.join("uv.lock")).unwrap();

    // Vendor (offline; blob staged locally).
    let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_vendored_applied(&parse_envelope(&stdout));

    // Artifact + PAIRED wiring (pyproject AND lock — either half alone is a
    // silent no-op / silent revert, spike claims 7/9).
    let wheel = vendored_wheel(&proj);
    let wheel_rel = format!(
        ".socket/vendor/pypi/{UUID}/{}",
        wheel.file_name().unwrap().to_string_lossy()
    );
    let pyproject = std::fs::read_to_string(proj.join("pyproject.toml")).unwrap();
    assert!(
        pyproject.contains("[tool.uv.sources]") && pyproject.contains(&wheel_rel),
        "pyproject must gain the [tool.uv.sources] path entry:\n{pyproject}"
    );
    let uvlock = std::fs::read_to_string(proj.join("uv.lock")).unwrap();
    assert!(
        uvlock.contains(&wheel_rel),
        "uv.lock must resolve six from the vendored wheel path:\n{uvlock}"
    );

    // Real-toolchain VEX: attest the vendored patch against the vendored WHEEL
    // (the distinct pypi vendored-artifact verification path), `(vendored)`.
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
            "pkg:pypi/app@1.0.0",
        ],
    );
    assert_eq!(code, 0, "vex failed.\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let vex_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
    let vex_stmts = vex_doc["statements"].as_array().unwrap();
    assert_eq!(
        vex_stmts.len(),
        1,
        "vendored pypi patch must be attested: {vex_doc}"
    );
    assert_eq!(vex_stmts[0]["vulnerability"]["name"], "GHSA-vend-pypi-real");
    assert_eq!(vex_stmts[0]["products"][0]["subcomponents"][0]["@id"], PURL);
    assert!(
        vex_stmts[0]["impact_statement"]
            .as_str()
            .unwrap()
            .contains("(vendored)"),
        "vendored attestation must carry the (vendored) marker: {vex_doc}"
    );

    // `uv lock --check` accepts the wired pair, and a plain `uv sync` both
    // leaves the lock byte-identical AND installs the patched wheel.
    let check = tool(&uv, &proj, &["lock", "--check"], &cache_env);
    assert_tool_ok(&check, "`uv lock --check` on the wired pair");
    let lock_wired = std::fs::read(proj.join("uv.lock")).unwrap();
    let resync = tool(&uv, &proj, &["sync", "-q"], &cache_env);
    assert_tool_ok(&resync, "plain `uv sync` on the wired pair");
    assert_eq!(
        std::fs::read(proj.join("uv.lock")).unwrap(),
        lock_wired,
        "plain `uv sync` must leave uv.lock byte-identical"
    );
    assert_eq!(
        python_oracle(&venv, &proj),
        "1",
        "uv sync must install the PATCHED vendored wheel"
    );

    // FRESH-CHECKOUT PROOF: pyproject + uv.lock + .socket only, EMPTY cache,
    // `uv sync --frozen --offline` (spike claim 3).
    assert_fresh_checkout_frozen_offline(&uv, tmp.path(), &proj, &lock_wired, python.as_deref());

    // Manifest-less VEX over that fresh checkout (a `scan --mode vendored` /
    // GitHub-app checkout's shape once the manifest is gone).
    manifestless_vex_tail(
        &uv,
        tmp.path(),
        &patched,
        &[
            ("pyproject.toml", &pyproject_before),
            ("uv.lock", &uvlock_before),
        ],
        python.as_deref(),
        "vendor",
    );

    // REVERT PROOF: both halves of the pair restored byte-for-byte.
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
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["status"], "success", "revert envelope: {renv}");
    assert_eq!(renv["summary"]["removed"], 1, "one entry reverted: {renv}");
    assert_eq!(
        std::fs::read(proj.join("pyproject.toml")).unwrap(),
        pyproject_before,
        "revert must restore pyproject.toml byte-identical"
    );
    assert_eq!(
        std::fs::read(proj.join("uv.lock")).unwrap(),
        uvlock_before,
        "revert must restore uv.lock byte-identical"
    );
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
}

/// #996: a `uv export`-ed requirements.txt names the vendored wheel. The
/// revert restores the uv pair but must keep the wheel (and the ledger
/// entry) while that export still installs from it; once the user
/// re-exports from the restored lock, a second revert finishes the cleanup.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_keeps_wheel_while_export_references_it() {
    uv_vendor_revert_keeps_wheel_while_export_at("uv-export", "requirements.txt");
}

/// #1167: the same keep when the export lands in a subdirectory the root
/// `requirements.txt` never includes (`uv export -o requirements/lock.txt`,
/// the common `requirements/` layout). Before the fix the probe listed only
/// the project root, so the revert deleted the wheel that file installs.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_keeps_wheel_while_subdir_export_references_it() {
    uv_vendor_revert_keeps_wheel_while_export_at("uv-export-subdir", "requirements/lock.txt");
}

/// #1213: the same keep for a PEP 751 lock exported into a subdirectory
/// (`uv export --format pylock.toml -o deploy/pylock.toml`, the deploy or
/// Docker context shape). Before the fix the subdirectory walk read only
/// `*.txt`, so the revert deleted the wheel that pylock installs.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_keeps_wheel_while_subdir_pylock_references_it() {
    uv_vendor_revert_keeps_wheel_while_export_at("uv-export-subdir-pylock", "deploy/pylock.toml");
}

/// #1252: the same keep for an export under a name that is neither
/// `*.txt` nor a Python lock name (Rye's `requirements.lock`, which
/// `uv export -o` keeps writing after a Rye -> uv move), at the root and
/// in a subdirectory. Before the fix the probe skipped the file by its
/// extension, so the revert deleted the wheel it installs.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_keeps_wheel_while_lock_named_export_references_it() {
    uv_vendor_revert_keeps_wheel_while_export_at(
        "uv-export-requirements-lock",
        "requirements.lock",
    );
    uv_vendor_revert_keeps_wheel_while_export_at(
        "uv-export-subdir-requirements-lock",
        "deploy/requirements.lock",
    );
}

fn uv_vendor_revert_keeps_wheel_while_export_at(tag: &str, out: &str) {
    let Some((uv, python)) = capstone_uv(tag) else {
        return;
    };
    // A `.toml` target is a PEP 751 export, which uv only writes from
    // 0.6.15 on.
    let pylock = out.ends_with(".toml");
    if pylock {
        let help = Command::new(&uv).args(["export", "--help"]).output();
        if !help.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("pylock.toml")) {
            println!("SKIP e2e_vendor_pypi_build({tag}): this uv cannot export pylock.toml");
            return;
        }
    }
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let cache = tmp.path().join("uv-cache");
    let mut cache_env: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", cache.to_str().unwrap())];
    if let Some(py) = python.as_deref() {
        cache_env.push(("UV_PYTHON", py));
    }
    if !setup_uv_six_project(&uv, &proj, &cache_env, tag) {
        return;
    }
    let installed_six = site_packages(&proj.join(".venv")).join("six.py");
    stage_patch(&proj, &installed_six);
    let pyproject_before = std::fs::read(proj.join("pyproject.toml")).unwrap();
    let uvlock_before = std::fs::read(proj.join("uv.lock")).unwrap();

    let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let wheel = vendored_wheel(&proj);
    if let Some(parent) = std::path::Path::new(out).parent() {
        std::fs::create_dir_all(proj.join(parent)).unwrap();
    }

    // The real `uv export` writes the vendored wheel path into the export.
    let export = |context: &str| {
        let mut args = vec!["export", "--frozen", "--no-emit-project", "-o", out];
        if pylock {
            args.extend(["--format", "pylock.toml"]);
        }
        let output = tool(&uv, &proj, &args, &cache_env);
        assert_tool_ok(&output, context);
        std::fs::read_to_string(proj.join(out)).unwrap()
    };
    let exported = export("`uv export` of the wired pair");
    assert!(
        exported.contains(&format!(".socket/vendor/pypi/{UUID}/")),
        "uv export must name the vendored wheel:\n{exported}"
    );

    let revert = || {
        run_socket(
            &proj,
            &[
                "vendor",
                "--revert",
                "--json",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        )
    };
    let (code, stdout, stderr) = revert();
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("vendor_revert_residual_reference") && stdout.contains(out),
        "the keep must name the exported file:\n{stdout}"
    );
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["summary"]["removed"], 0, "nothing removed: {renv}");
    assert!(
        wheel.is_file(),
        "the exported {out} still installs the wheel; it must be kept"
    );
    assert!(
        proj.join(".socket/vendor/state.json").is_file(),
        "the ledger entry must be kept with the wheel"
    );
    assert_eq!(
        std::fs::read(proj.join("pyproject.toml")).unwrap(),
        pyproject_before,
        "the uv pair is still restored byte-identical"
    );
    assert_eq!(std::fs::read(proj.join("uv.lock")).unwrap(), uvlock_before);

    // Re-export from the restored lock: nothing names the wheel any more,
    // so the kept entry now reverts and the artifact goes.
    let re_exported = export("`uv export` of the restored pair");
    assert!(!re_exported.contains(".socket/vendor"), "{re_exported}");
    let (code, stdout, stderr) = revert();
    assert_eq!(
        code, 0,
        "second revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(parse_envelope(&stdout)["summary"]["removed"], 1, "{stdout}");
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be removed once nothing references it"
    );
}

/// Vendor then revert six on a REAL uv project whose existing sources use
/// `sources_spelling`; the unwind must be silent, byte-identical, and leave
/// a pair `uv lock --check` accepts (#544 dotted keys, #524 sub-tables).
fn uv_sources_spelling_round_trip(tag: &str, sources_spelling: &str) {
    let Some((uv, python)) = capstone_uv(tag) else {
        return;
    };
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let cache = tmp.path().join("uv-cache");
    let mut cache_env: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", cache.to_str().unwrap())];
    if let Some(py) = python.as_deref() {
        cache_env.push(("UV_PYTHON", py));
    }
    if !setup_uv_six_project(&uv, &proj, &cache_env, tag) {
        return;
    }
    // Re-lock with a second, user-authored source in the spelling under
    // test (a direct wheel URL, so no local build backend is needed).
    let idna = "https://files.pythonhosted.org/packages/e5/3e/741d8c82801c347547f8a2a06aa57dbb1992be9e948df2ea0eda2c8b79e8/idna-3.7-py3-none-any.whl";
    std::fs::write(
        proj.join("pyproject.toml"),
        format!(
            "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\", \"idna\"]\n\n{}",
            sources_spelling.replace("{IDNA}", idna)
        ),
    )
    .unwrap();
    let relock = tool(&uv, &proj, &["lock", "-q"], &cache_env);
    if !relock.status.success() {
        println!(
            "SKIP e2e_vendor_pypi_build({tag}): `uv lock` with the idna source failed:\n{}",
            String::from_utf8_lossy(&relock.stderr)
        );
        return;
    }
    assert_tool_ok(&tool(&uv, &proj, &["sync", "-q"], &cache_env), "uv sync");
    let installed_six = site_packages(&proj.join(".venv")).join("six.py");
    stage_patch(&proj, &installed_six);
    let pyproject_before = std::fs::read(proj.join("pyproject.toml")).unwrap();
    let uvlock_before = std::fs::read(proj.join("uv.lock")).unwrap();

    let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_vendored_applied(&parse_envelope(&stdout));
    let check = tool(&uv, &proj, &["lock", "--check"], &cache_env);
    assert_tool_ok(&check, "`uv lock --check` on the wired pair");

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
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["status"], "success", "revert envelope: {renv}");
    assert!(
        !stdout.contains("vendor_lock_entry_drifted"),
        "socket-patch's own sources line is not drift: {renv}"
    );
    assert_eq!(
        String::from_utf8(std::fs::read(proj.join("pyproject.toml")).unwrap()).unwrap(),
        String::from_utf8(pyproject_before).unwrap(),
        "revert must restore pyproject.toml byte-identical"
    );
    assert_eq!(
        std::fs::read(proj.join("uv.lock")).unwrap(),
        uvlock_before,
        "revert must restore uv.lock byte-identical"
    );
    let check = tool(&uv, &proj, &["lock", "--check"], &cache_env);
    assert_tool_ok(&check, "`uv lock --check` after the revert");
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
}

#[test]
#[serial_test::serial]
fn uv_vendor_revert_dotted_sources_key() {
    uv_sources_spelling_round_trip(
        "uv-dotted-sources",
        "[tool.uv]\nsources.idna = { url = \"{IDNA}\" }\n",
    );
}

#[test]
#[serial_test::serial]
fn uv_vendor_revert_dotted_sources_url_key() {
    uv_sources_spelling_round_trip(
        "uv-dotted-sources-url",
        "[tool.uv]\nsources.idna.url = \"{IDNA}\"\n",
    );
}

#[test]
#[serial_test::serial]
fn uv_vendor_revert_sub_table_sources() {
    uv_sources_spelling_round_trip(
        "uv-sub-table-sources",
        "[tool.uv.sources.idna]\nurl = \"{IDNA}\"\n",
    );
}

/// A newer patch of six 1.16.0 than [`UUID`]'s.
const NEWER_UUID: &str = "5e6f7081-92a3-4b2c-9d3e-123456789abc";

/// Restage the manifest [`stage_patch`] wrote as patch `uuid` whose
/// patched `six.py` ends in `suffix`, with its blob.
fn restage_patch(proj: &Path, installed_six: &Path, uuid: &str, suffix: &str) {
    let orig = std::fs::read(installed_six).expect("installed six.py");
    let patched: Vec<u8> = [orig.as_slice(), suffix.as_bytes()].concat();
    let socket = proj.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    stage_patch(proj, installed_six);
    let manifest_path = socket.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let record = &mut manifest["patches"][PURL];
    record["uuid"] = uuid.into();
    record["files"]["six.py"]["afterHash"] = git_sha256(&patched).into();
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(git_sha256(&patched)), &patched).unwrap();
}

/// #2905: a formatter respells the `pyproject.toml` lines vendor wrote
/// without changing what uv reads (`fold`: pyproject-fmt's defaults fold
/// `[tool.uv.sources]` into `sources.<pkg> = …` under `[tool.uv]` and
/// space array brackets). On a REAL uv project the respelled pair must
/// still take a newer patch, and each undo command must put both files
/// back byte for byte. Before the fix the update and all three undos kept
/// the package as `vendor_lock_entry_drifted`.
fn uv_respelled_wiring_updates_and_undoes(
    tag: &str,
    pyproject: &str,
    fold: &dyn Fn(&str) -> String,
) {
    let Some((uv, python)) = capstone_uv(tag) else {
        return;
    };
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let cache = tmp.path().join("uv-cache");
    let mut cache_env: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", cache.to_str().unwrap())];
    if let Some(py) = python.as_deref() {
        cache_env.push(("UV_PYTHON", py));
    }
    std::fs::write(proj.join("pyproject.toml"), pyproject).unwrap();
    for step in [&["lock", "-q"][..], &["sync", "-q"][..]] {
        let out = tool(&uv, &proj, step, &cache_env);
        if !out.status.success() {
            println!(
                "SKIP e2e_vendor_pypi_build({tag}): `uv {}` failed (PyPI unreachable?):\n{}",
                step[0],
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
    }
    let installed_six = site_packages(&proj.join(".venv")).join("six.py");
    let pyproject_before = std::fs::read_to_string(proj.join("pyproject.toml")).unwrap();
    let uvlock_before = std::fs::read_to_string(proj.join("uv.lock")).unwrap();
    let cwd = proj.to_str().unwrap();

    // Vendor the staged patch, then respell the lines it wrote. uv must
    // read the respelled pair as it read the wired one.
    let vendor_and_fold = |uuid: &str, suffix: &str, what: &str| {
        restage_patch(&proj, &installed_six, uuid, suffix);
        let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
        assert_eq!(
            code, 0,
            "{what}: vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_vendored_applied(&parse_envelope(&stdout));
        let wired = std::fs::read_to_string(proj.join("pyproject.toml")).unwrap();
        assert!(
            wired.contains(&format!(".socket/vendor/pypi/{uuid}/")),
            "{what}: wired to patch {uuid}:\n{wired}"
        );
        let folded = fold(&wired);
        assert_ne!(folded, wired, "{what}: the fold must respell the file");
        std::fs::write(proj.join("pyproject.toml"), &folded).unwrap();
        let check = tool(&uv, &proj, &["lock", "--check"], &cache_env);
        assert_tool_ok(
            &check,
            &format!("{what}: `uv lock --check` on the respelled pair"),
        );
    };

    vendor_and_fold(UUID, PATCH_SUFFIX, "first patch");
    // The respelled wiring is this patch's own to a second run.
    let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
    assert_eq!(
        code, 0,
        "vendor over the respelled wiring.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("already_vendored"), "{stdout}");

    // A newer patch of the same release is vendored over it.
    let newer_suffix = format!("{PATCH_SUFFIX}SOCKET_PATCH_GENERATION = 2\n");
    vendor_and_fold(NEWER_UUID, &newer_suffix, "newer patch");
    for file in ["pyproject.toml", "uv.lock"] {
        let text = std::fs::read_to_string(proj.join(file)).unwrap();
        assert!(
            !text.contains(UUID),
            "{file} must not name the superseded patch:\n{text}"
        );
    }

    let purl_undo = |command: &'static str| -> Vec<&str> {
        vec![command, PURL, "--yes", "--json", "--offline", "--cwd", cwd]
    };
    let undos: [(&str, Vec<&str>); 3] = [
        (
            "vendor --revert",
            vec!["vendor", "--revert", "--json", "--cwd", cwd],
        ),
        ("rollback", purl_undo("rollback")),
        ("remove", purl_undo("remove")),
    ];
    for (round, (what, args)) in undos.iter().enumerate() {
        if round > 0 {
            vendor_and_fold(NEWER_UUID, &newer_suffix, what);
        }
        let (code, stdout, stderr) = run_socket(&proj, args);
        assert_eq!(
            code, 0,
            "{what} failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !stdout.contains("vendor_lock_entry_drifted") && !stdout.contains("vendor_revert_kept"),
            "{what}: a respelled line is not drift: {stdout}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("pyproject.toml")).unwrap(),
            pyproject_before,
            "{what} must restore pyproject.toml byte-identical"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("uv.lock")).unwrap(),
            uvlock_before,
            "{what} must restore uv.lock byte-identical"
        );
        let check = tool(&uv, &proj, &["lock", "--check"], &cache_env);
        assert_tool_ok(&check, &format!("`uv lock --check` after {what}"));
        assert!(
            !proj.join(".socket/vendor").exists(),
            "{what}: .socket/vendor must be fully removed"
        );
    }
}

/// A declared package: the `[tool.uv.sources]` table folded into
/// `[tool.uv]`.
#[test]
#[serial_test::serial]
fn uv_vendor_respelled_sources_table_updates_and_undoes() {
    uv_respelled_wiring_updates_and_undoes(
        "uv-respelled-sources",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [ \"six==1.16.0\" ]\n",
        &|wired| wired.replace("[tool.uv.sources]\nsix = ", "[tool.uv]\nsources.six = "),
    );
}

/// A transitive package: the table folded beside the override array, and
/// the array's brackets spaced.
#[test]
#[serial_test::serial]
fn uv_vendor_respelled_override_array_updates_and_undoes() {
    uv_respelled_wiring_updates_and_undoes(
        "uv-respelled-override",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [ \"python-dateutil==2.8.2\" ]\n\n[tool.uv]\nconstraint-dependencies = [ \"six==1.16.0\" ]\n",
        &|wired| {
            wired.replace(
                "override-dependencies = [\"six==1.16.0\"]\n\n[tool.uv.sources]\nsix = ",
                "override-dependencies = [ \"six==1.16.0\" ]\nsources.six = ",
            )
        },
    );
}

/// Vendor six on a REAL uv project, run `relock` (a uv command the user
/// runs after vendoring that re-serializes a lock array around our
/// element), then `vendor --revert`. The revert must recognise our element
/// inside uv's re-serialized array and unwind BOTH files: no drift, nothing
/// left routing through `.socket/vendor`, and `uv lock --check` accepts
/// the pair (#806, #821). Before the fix the pyproject side reverted alone
/// and `uv sync --locked` failed while revert reported success.
fn uv_relock_then_revert(tag: &str, pyproject: &str, relock: &[&str]) {
    uv_relock_then_unwind(tag, pyproject, relock, true);
}

/// The shared body of [`uv_relock_then_revert`]. `keeps_vendored` is false
/// for a relock that drops the dependency altogether (`uv remove six`,
/// #1140): uv deletes every fragment that routed through the wheel, so the
/// revert has nothing to restore, and must still converge instead of
/// drift-keeping the entry (which kept `vendor --check` red forever).
fn uv_relock_then_unwind(tag: &str, pyproject: &str, relock: &[&str], keeps_vendored: bool) {
    let Some((uv, python)) = capstone_uv(tag) else {
        return;
    };
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let cache = tmp.path().join("uv-cache");
    let mut cache_env: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", cache.to_str().unwrap())];
    if let Some(py) = python.as_deref() {
        cache_env.push(("UV_PYTHON", py));
    }
    std::fs::write(proj.join("pyproject.toml"), pyproject).unwrap();
    for step in [&["lock", "-q"][..], &["sync", "-q"][..]] {
        let out = tool(&uv, &proj, step, &cache_env);
        if !out.status.success() {
            println!(
                "SKIP e2e_vendor_pypi_build({tag}): `uv {}` failed (PyPI unreachable?):\n{}",
                step[0],
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
    }
    let installed_six = site_packages(&proj.join(".venv")).join("six.py");
    stage_patch(&proj, &installed_six);

    let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_vendored_applied(&parse_envelope(&stdout));
    let check = tool(&uv, &proj, &["lock", "--check"], &cache_env);
    assert_tool_ok(&check, "`uv lock --check` on the wired pair");

    let out = tool(&uv, &proj, relock, &cache_env);
    if !out.status.success() {
        println!(
            "SKIP e2e_vendor_pypi_build({tag}): `uv {}` failed (PyPI unreachable?):\n{}",
            relock.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let relocked = std::fs::read_to_string(proj.join("uv.lock")).unwrap();
    assert_eq!(
        relocked.contains(".socket/vendor/pypi/"),
        keeps_vendored,
        "the relock must {} six vendored: {relocked}",
        if keeps_vendored { "keep" } else { "drop" }
    );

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
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["status"], "success", "revert envelope: {renv}");
    assert!(
        !stdout.contains("vendor_lock_entry_drifted"),
        "uv re-serializing the array around our element is not drift: {renv}"
    );
    for file in ["pyproject.toml", "uv.lock"] {
        let text = std::fs::read_to_string(proj.join(file)).unwrap();
        assert!(
            !text.contains(".socket/vendor"),
            "{file} must be fully unwired:\n{text}"
        );
    }
    let check = tool(&uv, &proj, &["lock", "--check"], &cache_env);
    assert_tool_ok(&check, "`uv lock --check` after the revert");
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
}

/// #1140: `uv remove six` after vendoring drops the dependency, its
/// `[tool.uv.sources]` line and every uv.lock fragment that pointed at the
/// wheel. `vendor --revert` must retire the entry and delete the wheel
/// instead of keeping both as drift.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_after_uv_remove() {
    uv_relock_then_unwind(
        "uv-remove",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\", \"attrs>=20\"]\n",
        &["remove", "-q", "six"],
        false,
    );
}

/// #1287: six vendored TRANSITIVELY (through `[tool.uv]
/// override-dependencies` + sources, here beside a user
/// `constraint-dependencies` pin), then `uv remove python-dateutil` drops
/// six's `[[package]]` unit but leaves the `[tool.uv]` lines and the lock's
/// `[manifest]` records socket-patch wrote. `vendor --revert` must read the
/// vanished unit as removed and unwind the rest, instead of drift-keeping
/// everything (which left `vendor --check` red with a prune remedy that
/// changed nothing).
#[test]
#[serial_test::serial]
fn uv_vendor_revert_after_uv_remove_of_the_transitive_parent() {
    uv_relock_then_revert(
        "uv-remove-parent",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"python-dateutil==2.8.2\", \"attrs>=20\"]\n\n[tool.uv]\nconstraint-dependencies = [\"six==1.16.0\"]\n",
        &["remove", "-q", "python-dateutil"],
    );
}

/// #1374: six vendored TRANSITIVELY, then promoted to a direct dependency
/// with `uv add six==1.16.0`. uv writes a root `requires-dist` element
/// routed through the socket-written source, which no wiring record
/// covers. `vendor --revert` must put it back on the registry too, instead
/// of writing a pair whose lock still names the wheel (`uv sync --locked`
/// failed while revert exited 0).
#[test]
#[serial_test::serial]
fn uv_vendor_revert_after_promoting_the_transitive_to_direct() {
    uv_relock_then_revert(
        "uv-promote-transitive",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"python-dateutil==2.9.0.post0\", \"attrs>=20\"]\n\n[tool.uv]\nconstraint-dependencies = [\"six==1.16.0\"]\n",
        &["add", "-q", "six==1.16.0"],
    );
}

/// #821: six in a PEP 735 dev group, then `uv add --dev zipp` rewrites the
/// whole `requires-dev` group line.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_after_dev_group_relock() {
    uv_relock_then_revert(
        "uv-dev-group-relock",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = []\n\n[dependency-groups]\ndev = [\"six==1.16.0\", \"attrs>=20\"]\n",
        &["add", "-q", "--dev", "zipp"],
    );
}

/// #806: six arrives transitively next to a user-authored
/// `override-dependencies`, then `uv add idna` re-serializes `[manifest]
/// overrides` sorted and multi-line.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_after_manifest_overrides_relock() {
    uv_relock_then_revert(
        "uv-overrides-relock",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"python-dateutil==2.9.0.post0\"]\n\n[tool.uv]\nconstraint-dependencies = [\"six==1.16.0\"]\noverride-dependencies = [\"attrs>=20\"]\n",
        &["add", "-q", "idna==3.7"],
    );
}

/// #840: `uv add "six>=1.16"` while six is vendored rewrites pyproject.toml
/// but leaves uv.lock byte-identical (a path source records no specifier).
/// The revert must write the NEW specifier back, not the recorded
/// `==1.16.0` that leaves `uv sync --locked` red.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_after_declaration_edit() {
    uv_relock_then_revert(
        "uv-declaration-edit",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\", \"attrs>=20\"]\n",
        &["add", "-q", "six>=1.16"],
    );
}

/// #840 in a PEP 735 dev group: `uv add --dev "six>=1.16"`.
#[test]
#[serial_test::serial]
fn uv_vendor_revert_after_dev_group_declaration_edit() {
    uv_relock_then_revert(
        "uv-dev-declaration-edit",
        "[project]\nname = \"vendor-capstone\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = []\n\n[dependency-groups]\ndev = [\"six==1.16.0\", \"attrs>=20\"]\n",
        &["add", "-q", "--dev", "six>=1.16"],
    );
}

/// #869, the PEP 723 script-lock twin of #840: `uv add --script s.py
/// "six>=1.15"` while six is vendored rewrites the script but leaves
/// `s.py.lock` byte-identical (a path source records no specifier). The
/// revert must write the script's NEW specifier into the lock's
/// `[manifest] requirements`, not the recorded `==1.16.0` that leaves
/// `uv run --locked --script` red while the revert reports success.
#[test]
#[serial_test::serial]
fn uv_vendor_script_revert_after_declaration_edit() {
    const TAG: &str = "uv-script-declaration-edit";
    let Some((uv, python)) = capstone_uv(TAG) else {
        return;
    };
    if !uv_vex::uv_under_test().is_ok_and(|uv| uv.help_has(&["lock"], "--script")) {
        println!("UV-VEX lane=script({TAG}) step=all result=n/a (no `uv lock --script`)");
        return;
    }
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let cache = tmp.path().join("uv-cache");
    let venv = proj.join(".venv");
    let mut cache_env: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", cache.to_str().unwrap())];
    if let Some(py) = python.as_deref() {
        cache_env.push(("UV_PYTHON", py));
    }
    let mut venv_env = cache_env.clone();
    venv_env.push(("VIRTUAL_ENV", venv.to_str().unwrap()));
    std::fs::write(
        proj.join("s.py"),
        "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\n#     \"six==1.16.0\",\n#     \"attrs>=20\",\n# ]\n# ///\nimport six\n",
    )
    .unwrap();
    // uv runs a script in a cache env the crawlers cannot see; the
    // developer's in-project venv holds the copy the writers read.
    for (step, env) in [
        (&["lock", "-q", "--script", "s.py"][..], &cache_env),
        (&["venv", "-q", ".venv"][..], &cache_env),
        (&["pip", "install", "-q", "six==1.16.0"][..], &venv_env),
    ] {
        let out = tool(&uv, &proj, step, env);
        if !out.status.success() {
            println!(
                "SKIP e2e_vendor_pypi_build({TAG}): `uv {}` failed (PyPI unreachable?):\n{}",
                step.join(" "),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
    }
    stage_patch(&proj, &site_packages(&venv).join("six.py"));

    let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_vendored_applied(&parse_envelope(&stdout));
    let check = &["lock", "--script", "s.py", "--check"][..];
    assert_tool_ok(
        &tool(&uv, &proj, check, &cache_env),
        "`uv lock --script --check` on the wired pair",
    );
    let wired = std::fs::read_to_string(proj.join("s.py.lock")).unwrap();

    let out = tool(
        &uv,
        &proj,
        &["add", "-q", "--script", "s.py", "six>=1.15"],
        &cache_env,
    );
    if !out.status.success() {
        println!(
            "SKIP e2e_vendor_pypi_build({TAG}): `uv add --script` failed (PyPI unreachable?):\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let script = std::fs::read_to_string(proj.join("s.py")).unwrap();
    assert!(script.contains("six>=1.15"), "{script}");
    assert_eq!(
        std::fs::read_to_string(proj.join("s.py.lock")).unwrap(),
        wired,
        "uv leaves the vendored script lock byte-identical"
    );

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
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["status"], "success", "revert envelope: {renv}");
    assert!(
        !stdout.contains("vendor_lock_entry_drifted"),
        "a single-clause declaration edit is not drift: {renv}"
    );
    for file in ["s.py", "s.py.lock"] {
        let text = std::fs::read_to_string(proj.join(file)).unwrap();
        assert!(
            !text.contains(".socket/vendor"),
            "{file} must be fully unwired:\n{text}"
        );
    }
    let lock = std::fs::read_to_string(proj.join("s.py.lock")).unwrap();
    assert!(
        lock.contains("{ name = \"six\", specifier = \">=1.15\" }"),
        "the restored lock carries the script's specifier:\n{lock}"
    );
    assert_tool_ok(
        &tool(&uv, &proj, check, &cache_env),
        "`uv lock --script --check` after the revert",
    );
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
}

/// `get <uuid> --mode vendored` twin of the uv capstone above (v3.6): the
/// SAME vendor engine and wiring, driven through get's uuid path — exempt
/// from installed narrowing, so only the mocked `view/{uuid}` route is
/// needed. Unlike the capstone, NOTHING is staged locally: the record and
/// the patched content come from the API mock, get writes NO
/// `.socket/manifest.json` (the ledger's detached entry is the record), and
/// `.socket/blobs` must stay absent
/// (vendored downloads live in memory). Ends with the same fresh-checkout
/// `uv sync --frozen --offline` committability proof; the revert half stays
/// with the vendor capstone (same engine, same ledger).
// multi_thread: the CLI/uv subprocesses block a worker thread while wiremock
// keeps serving the view route on the others.
#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn uv_get_uuid_vendored_fresh_checkout_frozen_offline() {
    let Some((uv, python)) = capstone_uv("uv-get") else {
        return;
    };
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let cache = tmp.path().join("uv-cache");
    let mut cache_env: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", cache.to_str().unwrap())];
    if let Some(py) = python.as_deref() {
        cache_env.push(("UV_PYTHON", py));
    }

    // REAL fixture: pyproject + uv lock + uv sync (network allowed here).
    if !setup_uv_six_project(&uv, &proj, &cache_env, "uv-get") {
        return;
    }

    let venv = proj.join(".venv");
    let installed_six = site_packages(&venv).join("six.py");
    let orig = std::fs::read(&installed_six).expect("installed six.py");
    assert!(
        !orig.ends_with(PATCH_SUFFIX.as_bytes()),
        "pristine install must not carry the marker"
    );
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    let pyproject_before = std::fs::read(proj.join("pyproject.toml")).unwrap();
    let uvlock_before = std::fs::read(proj.join("uv.lock")).unwrap();

    // The API serves the record: view/{uuid} with REAL git-blob hashes over
    // the ACTUAL installed bytes + inline blob content.
    let server = MockServer::start().await;
    mount_view_mock(&server, &orig, &patched).await;

    let (code, stdout, stderr) = run_vendored(
        &VendorDriver::GetUuidVendored {
            api_url: &server.uri(),
        },
        &proj,
    );
    assert_eq!(
        code, 0,
        "get --mode vendored failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // get's envelope nests the vendor Envelope under "vendor" and drops
    // "applied" (structurally zero — the nested apply never runs).
    let env = parse_envelope(&stdout);
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["command"], "get", "envelope: {env}");
    assert_eq!(env["summary"]["downloaded"], 1, "envelope: {env}");
    assert!(
        env.get("applied").is_none(),
        "vendored get must drop 'applied': {env}"
    );
    assert_vendored_applied(&env);

    // get wrote NO manifest and NO blobs: the ledger's detached entry, keyed
    // by the suite's bare pypi purl, is the record.
    assert!(
        !proj.join(".socket/manifest.json").exists(),
        "get --mode vendored must NOT write the manifest (the ledger is the record)"
    );
    let state: serde_json::Value = serde_json::from_slice(
        &std::fs::read(proj.join(".socket/vendor/state.json")).expect("vendor ledger missing"),
    )
    .unwrap();
    assert_eq!(
        state["entries"][PURL]["uuid"], UUID,
        "the ledger must record the vendored patch under the bare purl: {state}"
    );
    assert_eq!(
        state["entries"][PURL]["detached"], true,
        "a get --mode vendored entry is detached: {state}"
    );
    assert!(
        !proj.join(".socket/blobs").exists(),
        "get --mode vendored must NOT persist blobs"
    );

    // Anti-vacuity: the record + blob content really came from the API.
    let view_hits = server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path().contains(&format!("/patches/view/{UUID}")))
        .count();
    assert!(view_hits >= 1, "the view route must have been consulted");

    // Same artifact + PAIRED wiring contract as the vendor capstone.
    let wheel = vendored_wheel(&proj);
    let wheel_rel = format!(
        ".socket/vendor/pypi/{UUID}/{}",
        wheel.file_name().unwrap().to_string_lossy()
    );
    let pyproject = std::fs::read_to_string(proj.join("pyproject.toml")).unwrap();
    assert!(
        pyproject.contains("[tool.uv.sources]") && pyproject.contains(&wheel_rel),
        "pyproject must gain the [tool.uv.sources] path entry:\n{pyproject}"
    );
    let uvlock = std::fs::read_to_string(proj.join("uv.lock")).unwrap();
    assert!(
        uvlock.contains(&wheel_rel),
        "uv.lock must resolve six from the vendored wheel path:\n{uvlock}"
    );

    // The wired pair is coherent, then the committability proof.
    let check = tool(&uv, &proj, &["lock", "--check"], &cache_env);
    assert_tool_ok(&check, "`uv lock --check` on the wired pair");
    let lock_wired = std::fs::read(proj.join("uv.lock")).unwrap();
    assert_fresh_checkout_frozen_offline(&uv, tmp.path(), &proj, &lock_wired, python.as_deref());

    // Manifest-less VEX over the fresh checkout: get never wrote a manifest;
    // the vendor ledger (+ wheel) and the pair remain.
    // Off the async runtime: the matrix's patch API owns its own runtime.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                manifestless_vex_tail(
                    &uv,
                    tmp.path(),
                    &patched,
                    &[
                        ("pyproject.toml", &pyproject_before),
                        ("uv.lock", &uvlock_before),
                    ],
                    python.as_deref(),
                    "get-uuid",
                )
            })
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e))
    });
}

// ── capstone 2: requirements.txt flavor (pip + `uv pip`) ──────────────

#[test]
#[serial_test::serial]
fn pip_requirements_vendor_fresh_checkout_no_index_and_revert() {
    let Some(python) = find_python() else {
        println!("SKIP e2e_vendor_pypi_build(pip): no python3/python on PATH");
        return;
    };
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("requirements.txt"), "six==1.16.0\n").unwrap();

    // REAL fixture: venv + pip install (network allowed here).
    let venv = proj.join(".venv");
    let mkvenv = tool(Path::new(python), &proj, &["-m", "venv", ".venv"], &[]);
    assert_tool_ok(&mkvenv, "python -m venv");
    let pip = venv.join("bin/pip");
    let install = tool(
        &pip,
        &proj,
        &[
            "install",
            "--disable-pip-version-check",
            "--quiet",
            "--no-cache-dir",
            "-r",
            "requirements.txt",
        ],
        &[],
    );
    if !install.status.success() {
        println!(
            "SKIP e2e_vendor_pypi_build(pip): `pip install six==1.16.0` failed (PyPI \
             unreachable?):\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        return;
    }

    let installed_six = site_packages(&venv).join("six.py");
    let patched = stage_patch(&proj, &installed_six);
    let requirements_before = std::fs::read(proj.join("requirements.txt")).unwrap();

    // Vendor (offline; blob staged locally).
    let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_vendored_applied(&parse_envelope(&stdout));

    // Artifact + the rewritten pin line (the spike-tested shape:
    // `./<wheel>  # socket-patch vendor: six==1.16.0`; `--hash=sha256:<hex>`
    // only in a file already in pip's hash-checking mode, #376).
    let wheel = vendored_wheel(&proj);
    let wheel_rel = format!(
        ".socket/vendor/pypi/{UUID}/{}",
        wheel.file_name().unwrap().to_string_lossy()
    );
    let requirements = std::fs::read_to_string(proj.join("requirements.txt")).unwrap();
    let vendor_line = requirements
        .lines()
        .find(|l| l.contains(&wheel_rel))
        .unwrap_or_else(|| {
            panic!("requirements.txt must carry the vendored wheel line:\n{requirements}")
        });
    assert!(
        vendor_line.starts_with(&format!("./{wheel_rel}")),
        "the path line must be ./-prefixed and project-relative: {vendor_line}"
    );
    assert!(
        !requirements.contains("--hash"),
        "an unhashed requirements.txt must stay unhashed, or pip's \
         hash-checking mode refuses every other requirement (#376):\n{requirements}"
    );
    assert!(
        !requirements
            .lines()
            .any(|l| l.trim_start().starts_with("six==")),
        "the original registry pin must be gone:\n{requirements}"
    );

    // FRESH-CHECKOUT PROOF (pip): requirements.txt + .socket only; install
    // with --no-index FROM THE PROJECT ROOT (bare relative paths resolve
    // against the CWD in both pip and uv — spike claim 3).
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(
        proj.join("requirements.txt"),
        fresh.join("requirements.txt"),
    )
    .unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));

    let fresh_venv = fresh.join(".venv");
    let mkvenv = tool(Path::new(python), &fresh, &["-m", "venv", ".venv"], &[]);
    assert_tool_ok(&mkvenv, "fresh python -m venv");
    let fresh_install = tool(
        &fresh_venv.join("bin/pip"),
        &fresh,
        &[
            "install",
            "--disable-pip-version-check",
            "--no-index",
            "-r",
            "requirements.txt",
        ],
        &[],
    );
    assert_tool_ok(
        &fresh_install,
        "fresh-checkout `pip install --no-index -r requirements.txt` (project root)",
    );
    assert_eq!(
        python_oracle(&fresh_venv, &fresh),
        "1",
        "pip must install the PATCHED vendored wheel"
    );

    // `uv pip` variant against the same fresh checkout (hash-checked too).
    if let Some(uv) = find_uv() {
        let uv_cache = tmp.path().join("uv-pip-cache");
        let uv_venv = fresh.join(".venv-uv");
        let envs: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", uv_cache.to_str().unwrap())];
        let mk = tool(&uv, &fresh, &["venv", "-q", ".venv-uv"], &envs);
        assert_tool_ok(&mk, "uv venv");
        let uv_venv_str = uv_venv.to_str().unwrap().to_string();
        let mut envs2: Vec<(&str, &str)> = vec![("UV_CACHE_DIR", uv_cache.to_str().unwrap())];
        envs2.push(("VIRTUAL_ENV", uv_venv_str.as_str()));
        let uv_install = tool(
            &uv,
            &fresh,
            &[
                "pip",
                "install",
                "-q",
                "--no-index",
                "-r",
                "requirements.txt",
            ],
            &envs2,
        );
        assert_tool_ok(
            &uv_install,
            "fresh-checkout `uv pip install --no-index -r requirements.txt` (project root)",
        );
        assert_eq!(
            python_oracle(&uv_venv, &fresh),
            "1",
            "uv pip must install the PATCHED vendored wheel"
        );
    } else {
        println!(
            "NOTE e2e_vendor_pypi_build(pip): `uv` not found, skipping the uv-pip variant \
             (pip half already proven)"
        );
    }

    // MANIFEST-LESS VEX over the installed fresh checkout.
    manifestless_vex(
        &fresh,
        "pip vendored fresh checkout",
        &patched,
        &requirements_before,
    );

    // REVERT PROOF.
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
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_envelope(&stdout);
    assert_eq!(renv["status"], "success", "revert envelope: {renv}");
    assert_eq!(renv["summary"]["removed"], 1, "one entry reverted: {renv}");
    assert_eq!(
        std::fs::read(proj.join("requirements.txt")).unwrap(),
        requirements_before,
        "revert must restore requirements.txt byte-identical to the pre-vendor snapshot"
    );
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
}

/// #977: the `# socket-patch vendor:` comment is bookkeeping pip never
/// reads. With it edited (respaced, a note appended) or stripped, a re-run
/// of `vendor` is in sync instead of appending a second line for the same
/// wheel, and `vendor --revert` still restores the registry pin.
#[test]
#[serial_test::serial]
fn pip_requirements_revert_after_the_vendor_comment_is_edited() {
    let Some(python) = find_python() else {
        println!("SKIP e2e_vendor_pypi_build(pip #977): no python3/python on PATH");
        return;
    };
    bake_leak_guards();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("requirements.txt"), "idna==3.7\nsix==1.16.0\n").unwrap();
    let venv = proj.join(".venv");
    let mkvenv = tool(Path::new(python), &proj, &["-m", "venv", ".venv"], &[]);
    assert_tool_ok(&mkvenv, "python -m venv");
    let install = tool(
        &venv.join("bin/pip"),
        &proj,
        &[
            "install",
            "--disable-pip-version-check",
            "--quiet",
            "--no-cache-dir",
            "-r",
            "requirements.txt",
        ],
        &[],
    );
    if !install.status.success() {
        println!(
            "SKIP e2e_vendor_pypi_build(pip #977): `pip install` failed (PyPI \
             unreachable?):\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        return;
    }
    stage_patch(&proj, &site_packages(&venv).join("six.py"));
    let requirements_before = std::fs::read(proj.join("requirements.txt")).unwrap();
    let blobs = proj.join(".socket/blobs");
    let blobs_before = tmp.path().join("blobs");
    common::fs_tree::copy_tree(&blobs, &blobs_before);

    let edits: [(&str, fn(&str) -> String); 3] = [
        ("respaced", |l| {
            l.replace("  # socket-patch vendor", " # socket-patch vendor")
        }),
        ("note appended", |l| format!("{l}  # CVE fix, do not bump")),
        ("stripped", |l| {
            l.split("  # socket-patch vendor")
                .next()
                .unwrap()
                .to_string()
        }),
    ];
    for (edit, apply_edit) in edits {
        if !blobs.exists() {
            common::fs_tree::copy_tree(&blobs_before, &blobs);
        }
        let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
        assert_eq!(
            code, 0,
            "{edit}: vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let wired = std::fs::read_to_string(proj.join("requirements.txt")).unwrap();
        let line = wired
            .lines()
            .find(|l| l.contains(".socket/vendor/pypi/"))
            .unwrap_or_else(|| panic!("{edit}: no vendor line:\n{wired}"))
            .to_string();
        let edited = wired.replace(&line, &apply_edit(&line));
        assert_ne!(edited, wired, "{edit}");
        std::fs::write(proj.join("requirements.txt"), &edited).unwrap();

        // Re-vendor: in sync, no second wheel line.
        let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &proj);
        assert_eq!(
            code, 0,
            "{edit}: re-vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let after = std::fs::read_to_string(proj.join("requirements.txt")).unwrap();
        assert_eq!(
            after, edited,
            "{edit}: re-vendor must leave the wired file alone"
        );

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
        assert_eq!(
            code, 0,
            "{edit}: revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let renv = parse_envelope(&stdout);
        assert_eq!(
            renv["summary"]["removed"], 1,
            "{edit}: one entry reverted: {renv}"
        );
        assert_eq!(
            std::fs::read(proj.join("requirements.txt")).unwrap(),
            requirements_before,
            "{edit}: revert must restore the registry pin"
        );
        assert!(
            !proj.join(".socket/vendor").exists(),
            "{edit}: .socket/vendor must be removed after revert"
        );
    }
}

#[test]
#[serial_test::serial]
fn pip_vendored_requirements_evaluate_environment_markers() {
    let python = find_python().expect("Python is required for the pip marker regression");
    let tmp = tempfile::tempdir().unwrap();
    for (label, marker, installed) in [
        ("excluded", "python_version < '2'", false),
        ("included", "python_version >= '2'", true),
    ] {
        let project = tmp.path().join(label);
        std::fs::create_dir_all(&project).unwrap();
        assert_tool_ok(
            &tool(Path::new(python), &project, &["-m", "venv", ".venv"], &[]),
            "create source venv",
        );
        let venv = project.join(".venv");
        assert_tool_ok(
            &tool(
                &venv.join("bin/pip"),
                &project,
                &["install", "--disable-pip-version-check", "six==1.16.0"],
                &[],
            ),
            "install upstream six",
        );
        let patched = stage_patch(&project, &site_packages(&venv).join("six.py"));
        // Hash-pinned (pip-compile style), so the fresh install below can run
        // `--require-hashes`: a hashed file keeps the vendor line hashed
        // (#376), and the marker must survive next to the `--hash`.
        let original = format!(
            "six==1.16.0 ; {marker} \\\n    --hash=sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254\n"
        );
        std::fs::write(project.join("requirements.txt"), &original).unwrap();
        let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &project);
        assert_eq!(code, 0, "vendor failed: {stdout}\n{stderr}");
        assert_vendored_applied(&parse_envelope(&stdout));

        let fresh = project.join("fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::copy(
            project.join("requirements.txt"),
            fresh.join("requirements.txt"),
        )
        .unwrap();
        common::fs_tree::copy_tree(&project.join(".socket"), &fresh.join(".socket"));
        assert_tool_ok(
            &tool(Path::new(python), &fresh, &["-m", "venv", ".venv"], &[]),
            "create fresh venv",
        );
        let fresh_venv = fresh.join(".venv");
        assert_tool_ok(
            &tool(
                &fresh_venv.join("bin/pip"),
                &fresh,
                &[
                    "install",
                    "--disable-pip-version-check",
                    "--no-index",
                    "--require-hashes",
                    "-r",
                    "requirements.txt",
                ],
                &[],
            ),
            "install vendored marker requirement",
        );
        let probe = tool(
            &fresh_venv.join("bin/python"),
            &fresh,
            &[
                "-c",
                "import importlib.util; print(importlib.util.find_spec('six') is not None)",
            ],
            &[],
        );
        assert_tool_ok(&probe, "inspect installed package");
        assert_eq!(
            String::from_utf8_lossy(&probe.stdout).trim(),
            if installed { "True" } else { "False" }
        );
        if installed {
            assert_eq!(python_oracle(&fresh_venv, &fresh), "1");
            // The marker-carrying vendored line attests manifest-less too.
            manifestless_vex(
                &fresh,
                &format!("pip vendored marker {label}"),
                &patched,
                original.as_bytes(),
            );
        }
        let (code, stdout, stderr) =
            run_socket(&project, &["vendor", "--revert", "--offline", "--json"]);
        assert_eq!(code, 0, "revert failed: {stdout}\n{stderr}");
        assert_eq!(
            std::fs::read_to_string(project.join("requirements.txt")).unwrap(),
            original
        );
    }
}

/// #1104: the #928 marker split with its branches in different files of
/// the `-r` tree (a layered `base.txt` plus a root file). pip merges the
/// tree into one requirement set, so vendoring must rewrite the 1.16.0
/// branch where it lives, leave the other version's branch alone in either
/// layout, install the patched wheel from a fresh `--no-index` checkout,
/// and revert byte-identically. Before the fix the file holding only the
/// other branch made vendored refuse with a false
/// `pypi_requirement_not_pinned`.
#[test]
#[serial_test::serial]
fn pip_vendored_requirements_marker_split_across_includes() {
    let python =
        find_python().expect("Python is required for the pip cross-file marker-split regression");
    let target = "six==1.16.0 ; python_full_version >= '3'\n";
    // Never matches the running interpreter.
    let other = "six==1.17.0 ; python_full_version < '3'\n";
    for (label, root_pin, include_pin) in [("root", target, other), ("include", other, target)] {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        assert_tool_ok(
            &tool(Path::new(python), &project, &["-m", "venv", ".venv"], &[]),
            "create source venv",
        );
        let venv = project.join(".venv");
        assert_tool_ok(
            &tool(
                &venv.join("bin/pip"),
                &project,
                &["install", "--disable-pip-version-check", "six==1.16.0"],
                &[],
            ),
            "install upstream six",
        );
        let patched = stage_patch(&project, &site_packages(&venv).join("six.py"));
        let root_original = format!("-r base.txt\n{root_pin}");
        let base_original = include_pin.to_string();
        std::fs::write(project.join("requirements.txt"), &root_original).unwrap();
        std::fs::write(project.join("base.txt"), &base_original).unwrap();

        let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &project);
        assert_eq!(code, 0, "[{label}] vendor failed: {stdout}\n{stderr}");
        assert_vendored_applied(&parse_envelope(&stdout));
        let (wired, untouched, untouched_original) = if label == "root" {
            ("requirements.txt", "base.txt", &base_original)
        } else {
            ("base.txt", "requirements.txt", &root_original)
        };
        assert_eq!(
            &std::fs::read_to_string(project.join(untouched)).unwrap(),
            untouched_original,
            "[{label}] the other branch's file must stay untouched"
        );
        let wired_now = std::fs::read_to_string(project.join(wired)).unwrap();
        let vendor_line = wired_now.lines().last().unwrap();
        assert!(
            vendor_line.starts_with("./.socket/vendor/pypi/")
                && vendor_line.contains(" ; python_full_version >= '3'  # socket-patch vendor:"),
            "[{label}] the 1.16.0 branch becomes a marker-carrying vendor line: {vendor_line}"
        );

        let fresh = project.join("fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        for file in ["requirements.txt", "base.txt"] {
            std::fs::copy(project.join(file), fresh.join(file)).unwrap();
        }
        common::fs_tree::copy_tree(&project.join(".socket"), &fresh.join(".socket"));
        assert_tool_ok(
            &tool(Path::new(python), &fresh, &["-m", "venv", ".venv"], &[]),
            "create fresh venv",
        );
        let fresh_venv = fresh.join(".venv");
        assert_tool_ok(
            &tool(
                &fresh_venv.join("bin/pip"),
                &fresh,
                &[
                    "install",
                    "--disable-pip-version-check",
                    "--no-index",
                    "-r",
                    "requirements.txt",
                ],
                &[],
            ),
            "install vendored cross-file marker-split requirements",
        );
        assert_eq!(python_oracle(&fresh_venv, &fresh), "1", "[{label}]");
        manifestless_vex_reverting(
            &fresh,
            &format!("pip vendored cross-file marker split {label}"),
            &patched,
            &|p: &Path| {
                std::fs::write(p.join("requirements.txt"), &root_original).unwrap();
                std::fs::write(p.join("base.txt"), &base_original).unwrap();
            },
        );

        let (code, stdout, stderr) =
            run_socket(&project, &["vendor", "--revert", "--offline", "--json"]);
        assert_eq!(code, 0, "[{label}] revert failed: {stdout}\n{stderr}");
        assert_eq!(
            std::fs::read_to_string(project.join("requirements.txt")).unwrap(),
            root_original
        );
        assert_eq!(
            std::fs::read_to_string(project.join("base.txt")).unwrap(),
            base_original
        );
    }
}

/// #928: `uv pip compile --universal` splits a package across marker
/// branches when it resolves differently per Python. Vendoring the patched
/// 1.16.0 must rewrite only that branch (marker and hash kept) and leave
/// the other version's branch alone, so a fresh `--no-index` checkout
/// installs the patched wheel on the matching Python, and revert is
/// byte-identical. Before the fix the other branch made vendored refuse
/// with a false `pypi_requirement_not_pinned`.
#[test]
#[serial_test::serial]
fn pip_vendored_requirements_marker_split_rewrites_matching_branch() {
    let python = find_python().expect("Python is required for the pip marker-split regression");
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("proj");
    std::fs::create_dir_all(&project).unwrap();
    assert_tool_ok(
        &tool(Path::new(python), &project, &["-m", "venv", ".venv"], &[]),
        "create source venv",
    );
    let venv = project.join(".venv");
    assert_tool_ok(
        &tool(
            &venv.join("bin/pip"),
            &project,
            &["install", "--disable-pip-version-check", "six==1.16.0"],
            &[],
        ),
        "install upstream six",
    );
    let patched = stage_patch(&project, &site_packages(&venv).join("six.py"));
    // The `uv pip compile --universal --generate-hashes` shape; the 1.17.0
    // branch can never match the running interpreter.
    let original = "six==1.16.0 ; python_full_version >= '3' \\\n    \
         --hash=sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254\n\
         six==1.17.0 ; python_full_version < '3' \\\n    \
         --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274\n";
    std::fs::write(project.join("requirements.txt"), original).unwrap();

    let (code, stdout, stderr) = run_vendored(&VendorDriver::VendorOffline, &project);
    assert_eq!(code, 0, "vendor failed: {stdout}\n{stderr}");
    assert_vendored_applied(&parse_envelope(&stdout));
    let requirements = std::fs::read_to_string(project.join("requirements.txt")).unwrap();
    assert!(
        requirements.ends_with(
            "six==1.17.0 ; python_full_version < '3' \\\n    \
             --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274\n"
        ),
        "the other branch must stay untouched:\n{requirements}"
    );
    let vendor_line = requirements.lines().next().unwrap();
    assert!(
        vendor_line.starts_with("./.socket/vendor/pypi/")
            && vendor_line.contains("; python_full_version >= '3' --hash=sha256:"),
        "the 1.16.0 branch becomes a hashed, marker-carrying vendor line: {vendor_line}"
    );

    let fresh = project.join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(
        project.join("requirements.txt"),
        fresh.join("requirements.txt"),
    )
    .unwrap();
    common::fs_tree::copy_tree(&project.join(".socket"), &fresh.join(".socket"));
    assert_tool_ok(
        &tool(Path::new(python), &fresh, &["-m", "venv", ".venv"], &[]),
        "create fresh venv",
    );
    let fresh_venv = fresh.join(".venv");
    assert_tool_ok(
        &tool(
            &fresh_venv.join("bin/pip"),
            &fresh,
            &[
                "install",
                "--disable-pip-version-check",
                "--no-index",
                "--require-hashes",
                "-r",
                "requirements.txt",
            ],
            &[],
        ),
        "install vendored marker-split requirements",
    );
    assert_eq!(python_oracle(&fresh_venv, &fresh), "1");
    manifestless_vex(
        &fresh,
        "pip vendored marker split",
        &patched,
        original.as_bytes(),
    );

    let (code, stdout, stderr) =
        run_socket(&project, &["vendor", "--revert", "--offline", "--json"]);
    assert_eq!(code, 0, "revert failed: {stdout}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(project.join("requirements.txt")).unwrap(),
        original
    );
}
