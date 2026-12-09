//! Real-Hatch capstone: HOSTED and VENDORED patches end to end with a pinned
//! Hatch 1.x release, finishing in manifest-less `socket-patch vex`. Before
//! this suite no real-Hatch e2e existed in this repo (a backtest script on the
//! Socket backend side was the only native coverage).
//!
//! Per Hatch release (`SOCKET_PATCH_HATCH_E2E_VERSION`, default
//! [`DEFAULT_VERSION`]) and per declaration flavor — `[project]
//! dependencies` (hatchling backend) and a `hatch.toml` `[envs.default]`
//! environment dependency:
//!
//! 1. bootstrap that Hatch with `uv`; the real `six==1.16.0` from PyPI is
//!    the pristine release (vendored: installed in the project venv the
//!    build rebuilds the wheel from; hosted: outside the project — the
//!    hosted rewriter reads the exact pin from the declaration);
//! 2. the synthetic patch appends a marker to `six.py`; a wiremock Socket
//!    API serves discovery, the grant, the view and the patched wheel;
//! 3. hosted: `scan --mode hosted --vex`; vendored: `scan --mode vendored
//!    --vendor-source build --vex` — the same-run VEX attests, and the
//!    declaration becomes `six @ <url>#sha256=…` /
//!    `six @ {root:uri}/.socket/vendor/pypi/<uuid>/<wheel>#sha256=…`;
//! 4. a FRESH checkout of the committable files (pyproject / hatch.toml,
//!    the package, `.socket/` minus the manifest) is installed by the real
//!    `hatch env create` (pip installer) and `import six` in that
//!    environment must see the patched bytes;
//! 5. manifest-less VEX there (`vex_pypi_real_common::VexMatrix`, with
//!    `VIRTUAL_ENV` naming Hatch's out-of-tree environment so the crawler
//!    hashes the real install): manifest deleted, tampered install (hosted),
//!    ledgers deleted (v5 hosted writes none), embedded `apply --vex` /
//!    `vendor --vex`, offline with no ledger → `record_unavailable`,
//!    declaration reverted → `vendor_unwired` / hosted: nothing names the
//!    patch (`--no-verify` too); plus the
//!    manifest-less `scan --vex` re-run and, hosted, the not-installed
//!    (pin) basis.
//!
//! Hatch 1.0 / 1.1 do not expand `{root:uri}` in environment
//! dependencies: the vendored ENV flavor must be refused
//! (`pypi_hatch_unsupported`) with the files untouched and nothing
//! attested.
//!
//! `#[ignore]`d (network + minutes per release): run with `--ignored`. Gate:
//! without `uv` / PyPI it SKIPs, unless `SOCKET_PATCH_HATCH_E2E_REQUIRED` is
//! set (CI). Tool venvs are cached under `$SOCKET_PATCH_PYPI_E2E_TOOLS`.
//!
//! Local per-release loop (set `SOCKET_PATCH_VEX_E2E_RESULTS=<file>` to
//! collect every step's verdict as JSON lines):
//!
//! ```sh
//! for v in 1.0.0 1.1.2 1.2.1 1.4.2 1.6.3 1.7.0 1.9.7 1.12.0 1.13.0 1.14.2 1.16.5 1.18.1; do
//!   SOCKET_PATCH_HATCH_E2E_REQUIRED=1 SOCKET_PATCH_HATCH_E2E_VERSION=$v \
//!     cargo test -p socket-patch-cli --test e2e_vex_build -- hatch:: --ignored || break
//! done
//! ```

use crate::vex_e2e_common;
use crate::vex_pypi_real_common;

use std::path::{Path, PathBuf};

use vex_e2e_common::{assert_attested, git_sha256};
use vex_pypi_real_common::*;

const REQUIRED: &str = "SOCKET_PATCH_HATCH_E2E_REQUIRED";
const DEFAULT_VERSION: &str = "1.16.5";
const PRODUCT: &str = "pkg:pypi/app@0.1.0";
const BUILD: &str =
    "[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n\n";

fn hatch_version() -> String {
    std::env::var("SOCKET_PATCH_HATCH_E2E_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_VERSION.to_string())
}

fn vtuple(v: &str) -> (u32, u32) {
    let mut it = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flavor {
    /// `[project].dependencies`.
    Project,
    /// `hatch.toml` `[envs.default].dependencies`.
    HatchTomlEnv,
}

impl Flavor {
    fn label(self) -> &'static str {
        match self {
            Flavor::Project => "project-deps",
            Flavor::HatchTomlEnv => "hatch.toml-env",
        }
    }

    fn native(self) -> Vec<(&'static str, String)> {
        let project = |deps: &str| {
            format!(
                "{BUILD}[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = {deps}\n"
            )
        };
        match self {
            Flavor::Project => vec![("pyproject.toml", project("[\"six==1.16.0\"]"))],
            Flavor::HatchTomlEnv => vec![
                ("pyproject.toml", project("[]")),
                (
                    "hatch.toml",
                    "[envs.default]\ndependencies = [\"six==1.16.0\"]\n".into(),
                ),
            ],
        }
    }
}

struct Hatch {
    version: String,
    uv: PathBuf,
    venv: PathBuf,
}

impl Hatch {
    fn exe(&self) -> PathBuf {
        venv_bin(&self.venv, "hatch")
    }

    fn python(&self) -> PathBuf {
        venv_bin(&self.venv, "python")
    }

    fn bin_path(&self) -> String {
        format!(
            "{}:{}",
            self.venv.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        )
    }

    /// Isolated Hatch state for one case: HOME, data (environments),
    /// cache and config all under `case`.
    fn case_env(&self, case: &Path) -> Vec<(String, String)> {
        for dir in ["home", "hatch-data", "hatch-cache"] {
            std::fs::create_dir_all(case.join(dir)).unwrap();
        }
        let config = case.join("hatch-config.toml");
        if !config.exists() {
            std::fs::write(&config, "").unwrap();
        }
        vec![
            ("HOME".into(), case.join("home").display().to_string()),
            ("PATH".into(), self.bin_path()),
            (
                "HATCH_DATA_DIR".into(),
                case.join("hatch-data").display().to_string(),
            ),
            (
                "HATCH_CACHE_DIR".into(),
                case.join("hatch-cache").display().to_string(),
            ),
            ("HATCH_CONFIG".into(), config.display().to_string()),
        ]
    }

    fn run(
        &self,
        project: &Path,
        envs: &[(String, String)],
        args: &[&str],
    ) -> std::process::Output {
        tool(&self.exe(), project, args, envs)
    }
}

/// Hatch 1.10 – 1.14 declare an unbounded `virtualenv` but call
/// `virtualenv.discovery.builtin.propose_interpreters`, which virtualenv 21
/// removed (every `hatch env create` then fails "Environment `default` is
/// incompatible"); 1.15+ work with 21.
fn pins_for(version: &str) -> Vec<String> {
    let mut pins = vec![format!("hatch=={version}")];
    let t = vtuple(version);
    if ((1, 10)..(1, 15)).contains(&t) {
        pins.push("virtualenv<21".into());
    }
    pins
}

fn hatch() -> Option<Hatch> {
    let version = hatch_version();
    let Some(uv) = find_uv() else {
        skip_or_fail(REQUIRED, "uv is not installed");
        return None;
    };
    match bootstrap_tool(&uv, "hatch", &version, "3.12", &pins_for(&version)) {
        Ok(venv) => Some(Hatch { version, uv, venv }),
        Err(e) => {
            skip_or_fail(REQUIRED, &format!("Hatch {version} bootstrap failed: {e}"));
            None
        }
    }
}

fn scan_mode_args(mode: Mode) -> Vec<&'static str> {
    match mode {
        Mode::Hosted => vec!["--mode=hosted"],
        Mode::Vendored => vec!["--mode", "vendored", "--vendor-source", "service"],
    }
}

fn write_native(dir: &Path, flavor: Flavor) {
    for (rel, text) in flavor.native() {
        std::fs::write(dir.join(rel), text).unwrap();
    }
}

fn flow(flavor: Flavor, mode: Mode) {
    let Some(hatch) = hatch() else { return };
    let version = hatch.version.clone();
    let cell = flavor.label();
    let what = format!("hatch {version} {cell} {}", mode.label());
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("proj");
    std::fs::create_dir_all(project.join("app")).unwrap();
    std::fs::write(project.join("app/__init__.py"), "").unwrap();
    write_native(&project, flavor);

    // The pristine release from PyPI. Vendored: inside the project, where
    // the build rebuilds the wheel from it. Hosted: OUTSIDE it — the hosted
    // rewriter reads the exact pin from the declaration itself, and a stale
    // pristine copy the crawler could see would (correctly) make the
    // same-run VEX omit the patch as `not_applied`.
    let pristine_venv = match mode {
        Mode::Vendored => project.join(".venv"),
        Mode::Hosted => tmp.path().join("pristine-venv"),
    };
    if let Err(e) = make_venv(&hatch.uv, &hatch.python(), &pristine_venv, &["six==1.16.0"]) {
        skip_or_fail(REQUIRED, &format!("{what}: six==1.16.0 from PyPI: {e}"));
        return;
    }
    let (_, pristine, _) =
        six_oracle(&venv_bin(&pristine_venv, "python"), &project).expect("pristine six");
    let patched = [pristine.as_slice(), PATCH_SUFFIX].concat();
    let api = RealApi::start(mode.uuid(), &pristine, &patched);
    let vex_out = project.join("scan.vex.json");
    let mut args = scan_mode_args(mode);
    args.extend(["--vex", vex_out.to_str().unwrap(), "--vex-product", PRODUCT]);
    let scan_envs = vec![("PATH".to_string(), hatch.bin_path())];
    let (code, env, stderr) = socket_scan(&project, &api, &args, &scan_envs);

    if mode == Mode::Vendored && flavor == Flavor::HatchTomlEnv && vtuple(&version) < (1, 2) {
        assert_ne!(code, Some(0), "{what}: must refuse: {env}");
        let codes: Vec<&str> = env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e["errorCode"].as_str())
            .collect();
        assert!(
            codes.contains(&"pypi_hatch_unsupported"),
            "{what}: {env}\n{stderr}"
        );
        for (rel, text) in flavor.native() {
            assert_eq!(
                std::fs::read_to_string(project.join(rel)).unwrap(),
                text,
                "{what}: {rel}"
            );
        }
        let doc = std::fs::read(&vex_out)
            .ok()
            .map(|b| serde_json::from_slice::<serde_json::Value>(&b).unwrap());
        vex_e2e_common::assert_absent(doc.as_ref(), PURL);
        record(
            "hatch",
            &version,
            &format!("{cell}/{}", mode.label()),
            "refused",
            "pass",
        );
        return;
    }

    // ── the wiring run ────────────────────────────────────────────────
    assert_eq!(code, Some(0), "{what}: scan failed: {env}\n{stderr}");
    let doc: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&vex_out).unwrap_or_else(|e| panic!("{what}: no same-run VEX ({e}): {env}")),
    )
    .unwrap();
    assert_attested(&doc, PURL, mode.uuid(), mode.marker(), VULNS);
    std::fs::remove_file(&vex_out).unwrap();
    let wired_file = match flavor {
        Flavor::Project => "pyproject.toml",
        Flavor::HatchTomlEnv => "hatch.toml",
    };
    let wired = std::fs::read_to_string(project.join(wired_file)).unwrap();
    assert!(
        !project
            .join(socket_patch_core::patch::redirect::REDIRECT_STATE_REL)
            .exists(),
        "{what}: v5 writes no redirect ledger"
    );
    match mode {
        Mode::Hosted => assert!(
            wired.contains(&format!(
                "six @ {}#sha256={}",
                api.artifact_url(),
                api.wheel_sha256
            )),
            "{what}: {wired}"
        ),
        Mode::Vendored => assert!(
            wired.contains(&format!(
                "six @ {{root:uri}}/.socket/vendor/pypi/{}/",
                mode.uuid()
            )),
            "{what}: {wired}"
        ),
    }
    let _ = std::fs::remove_dir_all(project.join(".venv"));
    record(
        "hatch",
        &version,
        &format!("{cell}/{}", mode.label()),
        "wired",
        "pass",
    );

    // ── #385: everyday pyproject edits must not block the revert ──────
    // A release bump and a new sibling dependency after vendoring: the
    // revert restores six's pin and drops the permission, keeping both.
    if mode == Mode::Vendored && flavor == Flavor::Project {
        let edited = tmp.path().join("edited");
        copy_tree(&project, &edited, &[]);
        let edit = |text: &str| {
            text.replacen("version = \"0.1.0\"", "version = \"0.2.0\"", 1)
                .replacen("dependencies = [", "dependencies = [\"idna==3.7\", ", 1)
        };
        std::fs::write(edited.join("pyproject.toml"), edit(&wired)).unwrap();
        let mut cmd = vex_e2e_common::hermetic::binary_command();
        vex_e2e_common::hermetic::scrub_extra(&mut cmd, &[vex_e2e_common::hermetic::Extra::Venv]);
        let out = cmd
            .args(["vendor", "--revert", "--json", "--cwd"])
            .arg(&edited)
            .current_dir(&edited)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{what}: revert after project edits: {}",
            out_text(&out)
        );
        let native = &flavor.native()[0].1;
        assert_eq!(
            std::fs::read_to_string(edited.join("pyproject.toml")).unwrap(),
            edit(native),
            "{what}: revert after project edits: {}",
            out_text(&out)
        );
        assert!(
            !edited
                .join(".socket/vendor/pypi")
                .join(mode.uuid())
                .exists(),
            "{what}: the vendored artifact was kept"
        );
        record(
            "hatch",
            &version,
            &format!("{cell}/{}", mode.label()),
            "revert-after-project-edits",
            "pass",
        );

        // Review on #481: an added, marked copy of the vendored requirement
        // still installs from the wheel, so the revert must refuse and keep
        // both the file and the artifact.
        let copied = tmp.path().join("copied");
        copy_tree(&project, &copied, &[]);
        let start = wired.find("\"six @").unwrap() + 1;
        let requirement = &wired[start..start + wired[start..].find('"').unwrap()];
        let with_copy = wired.replacen(
            "dependencies = [",
            &format!("dependencies = [\"{requirement} ; python_version >= '3.8'\", "),
            1,
        );
        std::fs::write(copied.join("pyproject.toml"), &with_copy).unwrap();
        let mut cmd = vex_e2e_common::hermetic::binary_command();
        vex_e2e_common::hermetic::scrub_extra(&mut cmd, &[vex_e2e_common::hermetic::Extra::Venv]);
        let out = cmd
            .args(["vendor", "--revert", "--json", "--cwd"])
            .arg(&copied)
            .current_dir(&copied)
            .output()
            .unwrap();
        assert_ne!(
            out.status.code(),
            Some(0),
            "{what}: revert with a copied vendored requirement: {}",
            out_text(&out)
        );
        assert_eq!(
            std::fs::read_to_string(copied.join("pyproject.toml")).unwrap(),
            with_copy,
            "{what}: revert with a copied vendored requirement"
        );
        assert!(
            copied
                .join(".socket/vendor/pypi")
                .join(mode.uuid())
                .exists(),
            "{what}: the still-referenced artifact was deleted: {}",
            out_text(&out)
        );
        record(
            "hatch",
            &version,
            &format!("{cell}/{}", mode.label()),
            "revert-refuses-copied-reference",
            "pass",
        );
    }

    // ── fresh checkout, real `hatch env create` ───────────────────────
    let fresh = tmp.path().join("fresh");
    copy_tree(&project, &fresh, &[".socket/manifest.json"]);
    let case_envs = hatch.case_env(&tmp.path().join("fresh-case"));
    let out = hatch.run(&fresh, &case_envs, &["env", "create"]);
    assert_ok(&out, &format!("{what}: hatch env create"));
    let found = hatch.run(&fresh, &case_envs, &["env", "find"]);
    assert_ok(&found, &format!("{what}: hatch env find"));
    let env_dir = PathBuf::from(
        String::from_utf8_lossy(&found.stdout)
            .trim()
            .lines()
            .last()
            .unwrap()
            .trim(),
    );
    let (module, bytes, marked) =
        six_oracle(&venv_bin(&env_dir, "python"), &fresh).unwrap_or_else(|| {
            panic!(
                "{what}: six not installed in {env_dir:?}: {}",
                out_text(&out)
            )
        });
    assert!(
        marked,
        "{what}: the patched module must be imported: {}",
        out_text(&out)
    );
    assert_eq!(git_sha256(&bytes), git_sha256(&patched), "{what}");
    // Both sides canonical: a macOS framework CPython (python.org /
    // actions/setup-python, Homebrew) realpaths `sys.prefix`, so `six.__file__`
    // reads `/private/var/…` while `hatch env find` echoes the `/var/…`
    // spelling of the same temp dir.
    let (module_real, env_real) = (
        module.canonicalize().unwrap(),
        env_dir.canonicalize().unwrap(),
    );
    assert!(
        module_real.starts_with(&env_real),
        "{what}: {module:?} outside {env_dir:?}"
    );
    record(
        "hatch",
        &version,
        &format!("{cell}/{}", mode.label()),
        "installed-patched",
        "pass",
    );

    // ── manifest-less VEX ─────────────────────────────────────────────
    let virtual_env = ("VIRTUAL_ENV".to_string(), env_dir.display().to_string());
    // Embedded re-scan on the manifest-less checkout (ledgers intact),
    // with the Hatch environment visible to the crawler.
    let rescan_vex = fresh.join("rescan.vex.json");
    let mut args = scan_mode_args(mode);
    args.extend([
        "--vex",
        rescan_vex.to_str().unwrap(),
        "--vex-product",
        PRODUCT,
    ]);
    let (code, env, stderr) = socket_scan(
        &fresh,
        &api,
        &args,
        &[scan_envs[0].clone(), virtual_env.clone()],
    );
    assert_eq!(
        code,
        Some(0),
        "{what}: manifest-less re-scan: {env}\n{stderr}"
    );
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rescan_vex).unwrap()).unwrap();
    assert_attested(&doc, PURL, mode.uuid(), mode.marker(), VULNS);
    std::fs::remove_file(&rescan_vex).unwrap();
    let _ = std::fs::remove_file(fresh.join(".socket/manifest.json"));
    assert_eq!(
        std::fs::read_to_string(fresh.join(wired_file)).unwrap(),
        wired,
        "{what}: re-scan idempotent"
    );
    record(
        "hatch",
        &version,
        &format!("{cell}/{}", mode.label()),
        "embedded-rescan-vex",
        "pass",
    );

    if mode == Mode::Hosted {
        // Not installed as far as the crawler knows: the declaration's
        // sha256 pin is the basis. The run points VIRTUAL_ENV at an EMPTY
        // virtualenv. With no venv at all, a Python project falls back to
        // the global interpreters, and on Ubuntu runners those carry apt's
        // python3-six 1.16.0 (`six-1.16.0.egg-info` in
        // /usr/lib/python3/dist-packages) — a real unpatched copy that vex
        // rightly refuses to attest over.
        let empty_venv = tmp.path().join("empty-venv");
        std::fs::create_dir_all(empty_venv.join(if cfg!(windows) {
            "Lib/site-packages"
        } else {
            "lib/python3.11/site-packages"
        }))
        .unwrap();
        let patch_api = vex_e2e_common::PatchApi::start(vec![(
            mode.uuid().to_string(),
            view(mode.uuid(), &pristine, &patched),
        )]);
        let run = vex_e2e_common::VexRun {
            patch_server_url: Some(api.uri()),
            product: Some(PRODUCT.into()),
            envs: vec![("VIRTUAL_ENV".into(), empty_venv.into_os_string())],
            ..vex_e2e_common::VexRun::online(&patch_api)
        };
        let out = vex_e2e_common::run_vex(&vex_e2e_common::binary(), &fresh, &run);
        assert_eq!(out.code, Some(0), "{what}: pin basis: {out}");
        assert_attested(out.doc(), PURL, mode.uuid(), mode.marker(), VULNS);
        record(
            "hatch",
            &version,
            &format!("{cell}/{}", mode.label()),
            "pin-basis-not-installed",
            "pass",
        );
    }

    let matrix = VexMatrix {
        pm: "hatch",
        version: &version,
        cell: cell.to_string(),
        mode,
        pristine: &pristine,
        patched: &patched,
        patch_server: api.uri(),
        envs: vec![(virtual_env.0.clone(), virtual_env.1.clone().into())],
        installed_module: Some(module),
    };
    matrix.run(&fresh, &project, &|dir: &Path| write_native(dir, flavor));
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_project_dependency_hosted() {
    flow(Flavor::Project, Mode::Hosted);
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_project_dependency_vendored() {
    flow(Flavor::Project, Mode::Vendored);
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_toml_environment_dependency_hosted() {
    flow(Flavor::HatchTomlEnv, Mode::Hosted);
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_toml_environment_dependency_vendored() {
    flow(Flavor::HatchTomlEnv, Mode::Vendored);
}

/// The project an existing-environment case runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// A `[project]` table; `six` is a project dependency.
    Project,
    /// `hatch.toml` and no `pyproject.toml`: Hatch only manages
    /// environments for the directory.
    HatchTomlAlone,
    /// A `pyproject.toml` with no `[project]` table.
    NoProjectTable,
}

impl Shape {
    fn label(self) -> &'static str {
        match self {
            Shape::Project => "project",
            Shape::HatchTomlAlone => "hatch.toml-alone",
            Shape::NoProjectTable => "no-project-table",
        }
    }

    /// The first Hatch release the case runs on.
    fn since(self) -> (u32, u32) {
        match self {
            Shape::Project => (1, 0),
            // Hatch 1.0 - 1.2 need a `pyproject.toml`.
            Shape::HatchTomlAlone => (1, 3),
            // The oldest release this was run on is 1.9.7.
            Shape::NoProjectTable => (1, 9),
        }
    }

    /// The project directory's name. Hatch names the environments of a
    /// project with no `[project]` table after it, PEP 503-normalized.
    fn dir(self) -> &'static str {
        match self {
            Shape::Project => "proj",
            Shape::HatchTomlAlone | Shape::NoProjectTable => "Svc.Tools_Demo",
        }
    }

    fn write(self, project: &Path) {
        std::fs::create_dir_all(project).unwrap();
        match self {
            Shape::Project => {
                std::fs::create_dir_all(project.join("app")).unwrap();
                std::fs::write(project.join("app/__init__.py"), "").unwrap();
                write_native(project, Flavor::Project);
            }
            Shape::HatchTomlAlone => std::fs::write(
                project.join("hatch.toml"),
                "[envs.default]\ndependencies = [\"six==1.16.0\"]\n",
            )
            .unwrap(),
            // Hatch 1.9 refuses to install a project with no `[project]`
            // table into its environment.
            Shape::NoProjectTable => std::fs::write(
                project.join("pyproject.toml"),
                "[tool.hatch.envs.default]\nskip-install = true\n\
                 dependencies = [\"six==1.16.0\"]\n",
            )
            .unwrap(),
        }
    }
}

/// #335: on a project whose Hatch env ALREADY exists (any developer
/// checkout, a warm CI cache), Hatch keeps the upstream `six` on the next
/// `hatch run`: pip, and uv before Hatch 1.16, never reinstall a present
/// release, and Hatch then records the env as synced. Hatch keeps that env
/// out of tree, so socket-patch must find it on its own (no `VIRTUAL_ENV`):
/// the scan warns with the Hatch remedy and names the env, `vex` from the
/// project root refuses to attest the unpatched env, and the named remedy
/// (`hatch env remove default`) really yields the patched bytes, which vex
/// then attests.
fn existing_env_flow(mode: Mode, shape: Shape) {
    let Some(hatch) = hatch() else { return };
    let version = hatch.version.clone();
    if vtuple(&version) < shape.since() {
        eprintln!("SKIP: Hatch {version} does not load {}", shape.label());
        return;
    }
    let what = format!(
        "hatch {version} existing-env {} {}",
        shape.label(),
        mode.label()
    );
    let tmp = tempfile::tempdir().unwrap();
    // From a directory with no `pyproject.toml` Hatch walks up to the
    // nearest `pyproject.toml` or `setup.py` and manages that directory
    // instead, so one left above the temp directory voids the case.
    if shape == Shape::HatchTomlAlone {
        let top = std::fs::canonicalize(tmp.path()).unwrap();
        let marked =
            |dir: &&Path| dir.join("pyproject.toml").is_file() || dir.join("setup.py").is_file();
        if let Some(above) = top.ancestors().find(marked) {
            skip_or_fail(
                REQUIRED,
                &format!(
                    "{what}: {} holds a pyproject.toml or setup.py, which Hatch takes for the project",
                    above.display()
                ),
            );
            return;
        }
    }
    let project = tmp.path().join(shape.dir());
    shape.write(&project);
    let case_envs = hatch.case_env(&tmp.path().join("case"));

    // The env as a developer has it: created from PyPI, upstream six.
    let out = hatch.run(&project, &case_envs, &["env", "create"]);
    if !out.status.success() {
        skip_or_fail(
            REQUIRED,
            &format!("{what}: hatch env create: {}", out_text(&out)),
        );
        return;
    }
    let found = hatch.run(&project, &case_envs, &["env", "find"]);
    assert_ok(&found, &format!("{what}: hatch env find"));
    let env_dir = PathBuf::from(
        String::from_utf8_lossy(&found.stdout)
            .trim()
            .lines()
            .last()
            .unwrap()
            .trim(),
    );
    let (_, pristine, marked) =
        six_oracle(&venv_bin(&env_dir, "python"), &project).expect("pristine six");
    assert!(!marked, "{what}: the env starts unpatched");
    let patched = [pristine.as_slice(), PATCH_SUFFIX].concat();
    let api = RealApi::start(mode.uuid(), &pristine, &patched);

    // Hatch's own state (data dir, config, HOME) but no VIRTUAL_ENV: the
    // crawler has to locate Hatch's out-of-tree env itself.
    let (code, env, stderr) = socket_scan(&project, &api, &scan_mode_args(mode), &case_envs);
    assert_eq!(code, Some(0), "{what}: scan failed: {env}\n{stderr}");
    let (warnings, code_name) = match mode {
        Mode::Hosted => (env["warnings"].clone(), "redirect_pypi_stale_install"),
        Mode::Vendored => (env["events"].clone(), "pypi_hatch_stale_install"),
    };
    let details: Vec<String> = warnings
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["code"] == code_name || w["errorCode"] == code_name)
        .map(|w| w.to_string())
        .collect();
    assert_eq!(
        details.len(),
        1,
        "{what}: {code_name} expected: {env}\n{stderr}"
    );
    assert!(
        details[0].contains("hatch env remove default"),
        "{what}: Hatch remedy: {}",
        details[0]
    );

    // The next `hatch run` keeps the upstream bytes, as the warning says.
    let out = hatch.run(&project, &case_envs, &["run", "python", "-c", "import six"]);
    assert_ok(&out, &format!("{what}: hatch run"));
    let (_, _, marked) = six_oracle(&venv_bin(&env_dir, "python"), &project).unwrap();
    assert!(
        !marked,
        "{what}: Hatch reinstalled; the premise no longer holds"
    );

    // vex from the project root sees the Hatch env: hosted attests
    // nothing over it; vendored attests the committed artifact (its
    // contract) but discloses the out-of-sync env with Hatch's remedy.
    let patch_api = vex_e2e_common::PatchApi::start(vec![(
        mode.uuid().to_string(),
        view(mode.uuid(), &pristine, &patched),
    )]);
    let run = vex_e2e_common::VexRun {
        patch_server_url: Some(api.uri()),
        product: Some(PRODUCT.into()),
        envs: case_envs
            .iter()
            .map(|(k, v)| (k.clone(), v.into()))
            .collect(),
        ..vex_e2e_common::VexRun::online(&patch_api)
    };
    let out = vex_e2e_common::run_vex(&vex_e2e_common::binary(), &project, &run);
    match mode {
        Mode::Hosted => vex_e2e_common::assert_absent(out.doc.as_ref(), PURL),
        Mode::Vendored => {
            assert_attested(out.doc(), PURL, mode.uuid(), mode.marker(), VULNS);
            let disclosed = out.envelope["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|w| {
                    w["code"] == "vendored_tree_out_of_sync"
                        && w["detail"]
                            .as_str()
                            .is_some_and(|d| d.contains("hatch env remove default"))
                });
            assert!(
                disclosed,
                "{what}: vendored_tree_out_of_sync with Hatch remedy: {out}"
            );
        }
    }
    record(
        "hatch",
        &version,
        &format!("existing-env/{}/{}", shape.label(), mode.label()),
        "stale-warned",
        "pass",
    );

    // The remedy works: the recreated env holds the patch, and vex attests.
    let out = hatch.run(&project, &case_envs, &["env", "remove", "default"]);
    assert_ok(&out, &format!("{what}: hatch env remove"));
    let out = hatch.run(&project, &case_envs, &["run", "python", "-c", "import six"]);
    assert_ok(&out, &format!("{what}: hatch run after remove"));
    let (_, bytes, marked) = six_oracle(&venv_bin(&env_dir, "python"), &project).unwrap();
    assert!(marked, "{what}: the recreated env must hold the patch");
    assert_eq!(git_sha256(&bytes), git_sha256(&patched), "{what}");
    let out = vex_e2e_common::run_vex(&vex_e2e_common::binary(), &project, &run);
    assert_eq!(out.code, Some(0), "{what}: vex after the remedy: {out}");
    assert_attested(out.doc(), PURL, mode.uuid(), mode.marker(), VULNS);
    record(
        "hatch",
        &version,
        &format!("existing-env/{}/{}", shape.label(), mode.label()),
        "remedy-attested",
        "pass",
    );
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_existing_env_hosted() {
    existing_env_flow(Mode::Hosted, Shape::Project);
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_existing_env_vendored() {
    existing_env_flow(Mode::Vendored, Shape::Project);
}

/// #2534: Hatch manages environments for a directory with no `[project]`
/// table, and stores them under a name it derives itself. socket-patch has
/// to find the environment there, as it does for a named project.
#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_existing_env_hatch_toml_alone_hosted() {
    existing_env_flow(Mode::Hosted, Shape::HatchTomlAlone);
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_existing_env_hatch_toml_alone_vendored() {
    existing_env_flow(Mode::Vendored, Shape::HatchTomlAlone);
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_existing_env_no_project_table_hosted() {
    existing_env_flow(Mode::Hosted, Shape::NoProjectTable);
}

#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_existing_env_no_project_table_vendored() {
    existing_env_flow(Mode::Vendored, Shape::NoProjectTable);
}

/// #505: a vendored scan run from a member of a Hatch 1.16+ workspace whose
/// root environment installs the member's `[project]` dependencies (read
/// raw, so `{root:uri}` would reach pip unexpanded) is refused with
/// `pypi_hatch_unsupported` and writes nothing; the workspace root's real
/// `hatch env create` still succeeds afterwards.
#[test]
#[ignore = "real Hatch + PyPI; run with --ignored (CI: SOCKET_PATCH_HATCH_E2E_REQUIRED=1)"]
fn hatch_workspace_member_vendored_is_refused() {
    let Some(hatch) = hatch() else { return };
    let version = hatch.version.clone();
    if vtuple(&version) < (1, 16) {
        eprintln!("SKIP: Hatch {version} has no workspaces");
        return;
    }
    let what = format!("hatch {version} workspace-member/vendored");
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let member = ws.join("libs/lib1");
    std::fs::create_dir_all(ws.join("src/app")).unwrap();
    std::fs::create_dir_all(member.join("src/lib1")).unwrap();
    std::fs::write(ws.join("src/app/__init__.py"), "").unwrap();
    std::fs::write(member.join("src/lib1/__init__.py"), "").unwrap();
    let root_pyproject = format!(
        "{BUILD}[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = []\n\n\
         [tool.hatch.build.targets.wheel]\npackages = [\"src/app\"]\n\n\
         [tool.hatch.envs.default.workspace]\nmembers = [\"libs/*\"]\n"
    );
    let member_pyproject = format!(
        "{BUILD}[project]\nname = \"lib1\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\"]\n\n\
         [tool.hatch.build.targets.wheel]\npackages = [\"src/lib1\"]\n"
    );
    std::fs::write(ws.join("pyproject.toml"), &root_pyproject).unwrap();
    std::fs::write(member.join("pyproject.toml"), &member_pyproject).unwrap();

    let pristine_venv = member.join(".venv");
    if let Err(e) = make_venv(&hatch.uv, &hatch.python(), &pristine_venv, &["six==1.16.0"]) {
        skip_or_fail(REQUIRED, &format!("{what}: six==1.16.0 from PyPI: {e}"));
        return;
    }
    let (_, pristine, _) =
        six_oracle(&venv_bin(&pristine_venv, "python"), &member).expect("pristine six");
    let patched = [pristine.as_slice(), PATCH_SUFFIX].concat();
    let api = RealApi::start(Mode::Vendored.uuid(), &pristine, &patched);
    let scan_envs = vec![("PATH".to_string(), hatch.bin_path())];
    let (code, env, stderr) =
        socket_scan(&member, &api, &scan_mode_args(Mode::Vendored), &scan_envs);
    assert_ne!(code, Some(0), "{what}: must refuse: {env}\n{stderr}");
    let events: Vec<&serde_json::Value> = env["events"].as_array().into_iter().flatten().collect();
    assert!(
        events
            .iter()
            .any(|e| e["errorCode"] == "pypi_hatch_unsupported"
                && e.to_string().contains("Hatch workspace")),
        "{what}: {env}\n{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(member.join("pyproject.toml")).unwrap(),
        member_pyproject,
        "{what}: member pyproject must be untouched"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("pyproject.toml")).unwrap(),
        root_pyproject,
        "{what}: root pyproject must be untouched"
    );
    let _ = std::fs::remove_dir_all(&pristine_venv);

    // The workspace root env still syncs from the untouched member.
    let case = tmp.path().join("case");
    let envs = hatch.case_env(&case);
    let out = hatch.run(&ws, &envs, &["env", "create"]);
    assert!(
        out.status.success(),
        "{what}: root `hatch env create`: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    record(
        "hatch",
        &version,
        "workspace-member/vendored",
        "refused",
        "pass",
    );
}
