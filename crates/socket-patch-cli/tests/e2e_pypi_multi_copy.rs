//! Agent-mode PyPI apply over SEVERAL installed copies of one release.
//!
//! The Python crawler can resolve one `name@version` in more than one
//! candidate site-packages dir: a Pipenv project with both a WORKON_HOME
//! venv and an auto-detected `./.venv` (#529), or the user site beside a
//! system `dist-packages` in global scope (#501). Which copy the
//! interpreter imports is not knowable without running the project's tool,
//! so `apply` must patch EVERY copy (as it does for npm and gem, and as
//! `rollback` already restores every copy). Patching only the first one
//! left the imported copy vulnerable while `vex` attested `not_affected`.
//!
//! Hand-built site-packages layouts, a staged manifest + blobs, `--offline`:
//! no Python, network or package manager needed for #529; #501 swaps in a
//! stub `python3` whose `site` answer lists a system dir and the user site.

mod common;

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

const PURL: &str = "pkg:pypi/dupkit@1.0.0";
const UUID: &str = "52952952-9529-4529-8529-529529529529";
const FILE: &str = "dupkit/__init__.py";
const ORIGINAL: &[u8] = b"VERSION = 'original'\n";
const PATCHED: &[u8] = b"VERSION = 'patched'\n";

/// Env vars that redirect Python/Pipenv discovery; removed from every
/// child so an activated shell or CI image cannot change which dirs the
/// crawler probes.
const DISCOVERY_VARS: &[&str] = &[
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "WORKON_HOME",
    "PIPENV_ACTIVE",
    "PIPENV_IGNORE_VIRTUALENVS",
    "PIPENV_NO_IGNORE_VIRTUALENVS",
    "PIPENV_VENV_IN_PROJECT",
    "PIPENV_NO_VENV_IN_PROJECT",
    "PIPENV_CUSTOM_VENV_NAME",
    "PIPENV_PIPFILE",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONUSERBASE",
];

/// Run the binary in `cwd` with the `SOCKET_*` and discovery env scrubbed
/// and exactly `env` added.
fn run(cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = common::hermetic::command(&common::binary());
    cmd.args(args).current_dir(cwd);
    for name in DISCOVERY_VARS {
        cmd.env_remove(name);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run socket-patch");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `<venv>/lib/python3.12/site-packages` (`Lib\site-packages` on Windows),
/// the layout `find_site_packages_under` probes.
fn venv_site_packages(venv: &Path) -> PathBuf {
    if cfg!(windows) {
        venv.join("Lib").join("site-packages")
    } else {
        venv.join("lib").join("python3.12").join("site-packages")
    }
}

/// Install a pristine `dupkit 1.0.0` (dist-info + module) into `site`.
/// Returns the module file the patch rewrites.
fn install_dupkit(site: &Path) -> PathBuf {
    let dist = site.join("dupkit-1.0.0.dist-info");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(
        dist.join("METADATA"),
        "Metadata-Version: 2.1\nName: dupkit\nVersion: 1.0.0\n",
    )
    .unwrap();
    let module = site.join(FILE);
    std::fs::create_dir_all(module.parent().unwrap()).unwrap();
    std::fs::write(&module, ORIGINAL).unwrap();
    module
}

/// Stage the agent patch for `dupkit 1.0.0` (with one vulnerability so
/// `vex` has a statement to emit) and its before/after blobs.
fn stage_patch(project: &Path) {
    let socket = project.join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = json!({
        "patches": {
            PURL: {
                "uuid": UUID,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": { FILE: {
                    "beforeHash": common::git_sha256(ORIGINAL),
                    "afterHash": common::git_sha256(PATCHED),
                }},
                "vulnerabilities": { "GHSA-dupk-dupk-dupk": {
                    "cves": ["CVE-2026-0529"],
                    "summary": "dupkit test vulnerability",
                    "severity": "high",
                    "description": "synthetic",
                }},
                "description": "synthetic multi-copy test patch",
                "license": "MIT",
                "tier": "free",
            }
        }
    });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    common::write_blob(&socket, &common::git_sha256(ORIGINAL), ORIGINAL);
    common::write_blob(&socket, &common::git_sha256(PATCHED), PATCHED);
}

fn envelope(stdout: &str, stderr: &str) -> Value {
    serde_json::from_str(stdout)
        .unwrap_or_else(|e| panic!("not a JSON envelope ({e}):\n{stdout}\nstderr:\n{stderr}"))
}

/// Apply, check every copy is patched, `vex` attests, then rollback
/// restores every copy.
fn assert_every_copy_patched(
    cwd: &Path,
    global: bool,
    env: &[(&str, &str)],
    copies: &[(&str, &Path)],
) {
    let g: &[&str] = if global { &["-g"] } else { &[] };
    let with = |base: &[&'static str]| -> Vec<&str> { base.iter().chain(g).copied().collect() };

    let (code, stdout, stderr) = run(cwd, &with(&["apply", "--offline", "--json"]), env);
    assert_eq!(
        code, 0,
        "apply failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env_json = envelope(&stdout, &stderr);
    for (label, module) in copies {
        assert_eq!(
            std::fs::read(module).unwrap(),
            PATCHED,
            "the {label} copy must be patched: apply has to patch EVERY \
             installed copy, the interpreter may import any of them\n\
             stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
    let applied = env_json["events"]
        .as_array()
        .expect("envelope events array")
        .iter()
        .filter(|e| e["purl"] == json!(PURL) && e["action"] == json!("applied"))
        .count();
    assert_eq!(
        applied,
        copies.len(),
        "one `applied` event per patched copy\nstdout:\n{stdout}"
    );

    // A re-run sees every copy already patched: nothing fails.
    let (code, stdout, stderr) = run(cwd, &with(&["apply", "--offline", "--json"]), env);
    assert_eq!(code, 0, "re-apply\nstdout:\n{stdout}\nstderr:\n{stderr}");

    let (code, stdout, stderr) = run(
        cwd,
        &with(&["vex", "--offline", "--product", "pkg:pypi/app@1.0.0"]),
        env,
    );
    assert_eq!(code, 0, "vex\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let doc = envelope(&stdout, &stderr);
    let stmts = doc["statements"].as_array().expect("statements");
    assert_eq!(stmts.len(), 1, "vex doc:\n{stdout}");
    assert_eq!(
        stmts[0]["status"],
        json!("not_affected"),
        "vex doc:\n{stdout}"
    );

    let (code, stdout, stderr) = run(
        cwd,
        &with(&["rollback", "--offline", "--json", "--yes"]),
        env,
    );
    assert_eq!(code, 0, "rollback\nstdout:\n{stdout}\nstderr:\n{stderr}");
    for (label, module) in copies {
        assert_eq!(
            std::fs::read(module).unwrap(),
            ORIGINAL,
            "rollback must restore the {label} copy\nstdout:\n{stdout}"
        );
    }
}

/// #529: a Pipenv project with a WORKON_HOME venv AND an auto-detected
/// `./.venv` (nothing explicit about which Pipenv uses). Pipenv up to
/// 2026.1 runs `./.venv`, 2026.2+ the WORKON_HOME one; the crawler returns
/// both, WORKON_HOME first. Apply used to patch only the WORKON_HOME copy,
/// leaving the `./.venv` copy older Pipenv imports unpatched.
#[test]
fn pipenv_workon_home_and_dot_venv_copies_are_all_patched() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("proj");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("Pipfile"),
        "[packages]\ndupkit = \"==1.0.0\"\n",
    )
    .unwrap();
    let workon = tmp.path().join("wh");
    let workon_copy = install_dupkit(&venv_site_packages(&workon.join("proj-env")));
    let in_tree_copy = install_dupkit(&venv_site_packages(&project.join(".venv")));
    stage_patch(&project);

    let workon_str = workon.to_str().unwrap();
    assert_every_copy_patched(
        &project,
        false,
        &[
            ("WORKON_HOME", workon_str),
            ("PIPENV_CUSTOM_VENV_NAME", "proj-env"),
            ("HOME", tmp.path().to_str().unwrap()),
        ],
        &[
            ("WORKON_HOME venv", workon_copy.as_path()),
            ("./.venv", in_tree_copy.as_path()),
        ],
    );
}

/// #501: the same release in a system site dir and in the user site. The
/// interpreter's `site` answer lists the system dirs first and the user
/// site last, while `sys.path` imports the user site first. Apply used to
/// patch only the first (shadowed, system) copy, so the imported user-site
/// copy stayed vulnerable while `vex -g` attested it.
#[cfg(unix)]
#[test]
fn global_system_and_user_site_copies_are_all_patched() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home");
    let system_site = root.join("usr/lib/python3/dist-packages");
    let user_site = home.join(".local/lib/python3.12/site-packages");
    let system_copy = install_dupkit(&system_site);
    let user_copy = install_dupkit(&user_site);

    // Stub interpreter: `python3 --version` succeeds, and the `site` query
    // prints `getsitepackages()` then `getusersitepackages()`, exactly the
    // order the real query prints.
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let stub = bin.join("python3");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'Python 3.12.0'; exit 0; fi\n\
             printf '%s\\n%s\\n' '{}' '{}'\n",
            system_site.display(),
            user_site.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let project = root.join("work");
    std::fs::create_dir_all(&project).unwrap();
    stage_patch(&project);

    let path = format!("{}:/usr/bin:/bin", bin.display());
    assert_every_copy_patched(
        &project,
        true,
        &[("PATH", path.as_str()), ("HOME", home.to_str().unwrap())],
        &[
            ("system dist-packages", system_copy.as_path()),
            ("user site", user_copy.as_path()),
        ],
    );
}

/// A stub `python3` in `bin` that answers `--version` and names `sites` as
/// its site-packages, as the crawler's `site` query reads a real one.
#[cfg(unix)]
fn stub_python(bin: &Path, sites: &[&Path]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(bin).unwrap();
    let mut script = String::from(
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'Python 3.12.0'; exit 0; fi\n",
    );
    for site in sites {
        script.push_str(&format!("printf '%s\\n' '{}'\n", site.display()));
    }
    let stub = bin.join("python3");
    std::fs::write(&stub, script).unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A project with no environment of its own is scanned in the interpreter
/// on `PATH`, for the packages it declares. A patch an earlier run left in
/// another environment on the machine is out of that scan's reach, and so
/// is its record: the scan finds nothing, and a `--prune` is skipped. The
/// run still names the record and the `rollback` that restores the copy,
/// and keeps the record.
#[cfg(unix)]
#[test]
fn a_skipped_prune_names_a_patch_still_installed_outside_the_projects_interpreter() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home");
    let project = root.join("work");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("requirements.txt"), "# no dependencies\n").unwrap();
    stage_patch(&project);
    // The interpreter on PATH holds nothing of the project's.
    let system_site = root.join("usr/lib/python3/dist-packages");
    std::fs::create_dir_all(&system_site).unwrap();
    let bin = root.join("bin");
    stub_python(&bin, &[&system_site]);
    // A pipx app's environment holds the patched copy.
    let tool_site = home.join(".local/pipx/venvs/sometool/lib/python3.12/site-packages");
    let tool_copy = install_dupkit(&tool_site);
    std::fs::write(&tool_copy, PATCHED).unwrap();

    let path = format!("{}:/usr/bin:/bin", bin.display());
    let env = [("PATH", path.as_str()), ("HOME", home.to_str().unwrap())];
    let (code, stdout, stderr) = run(
        &project,
        &["scan", "--mode", "agent", "--prune", "--json"],
        &env,
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let json = envelope(&stdout, &stderr);
    let warnings = json["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings.iter().any(|w| {
            w["code"] == "pypi_installed_patch_kept"
                && w["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains(PURL) && d.contains("--global"))
        }),
        "the still-patched copy must be named: {json:#}"
    );
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(project.join(".socket/manifest.json")).unwrap())
            .unwrap();
    assert!(manifest["patches"].get(PURL).is_some(), "{manifest:#}");
    assert_eq!(std::fs::read(&tool_copy).unwrap(), PATCHED);

    // Restored copy: nothing to name.
    std::fs::write(&tool_copy, ORIGINAL).unwrap();
    let (code, stdout, stderr) = run(
        &project,
        &["scan", "--mode", "agent", "--prune", "--json"],
        &env,
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let json = envelope(&stdout, &stderr);
    assert!(
        !json["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|w| w["code"] == "pypi_installed_patch_kept"),
        "{json:#}"
    );
}

/// A stale patch whose old copy is still patched in a tool's environment:
/// the project moved to `dupkit 2.0.0`, which the interpreter on `PATH`
/// holds, and a pipx environment still holds the patched 1.0.0. `apply`
/// skips the record without failing, and names the one command that
/// clears it: a global `rollback`, since `scan --prune` keeps the record
/// and a plain `rollback` does not reach that copy. Run as printed, it
/// restores the copy and removes the record.
#[cfg(unix)]
#[test]
fn a_stale_patch_still_installed_in_a_tool_environment_names_the_global_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home");
    let project = root.join("work");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("requirements.txt"), "dupkit==2.0.0\n").unwrap();
    stage_patch(&project);
    // The interpreter on PATH holds the version the project uses now.
    let system_site = root.join("usr/lib/python3/dist-packages");
    let dist = system_site.join("dupkit-2.0.0.dist-info");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(
        dist.join("METADATA"),
        "Metadata-Version: 2.1\nName: dupkit\nVersion: 2.0.0\n",
    )
    .unwrap();
    std::fs::create_dir_all(system_site.join("dupkit")).unwrap();
    std::fs::write(system_site.join(FILE), ORIGINAL).unwrap();
    let bin = root.join("bin");
    stub_python(&bin, &[&system_site]);
    // A pipx app's environment still holds the patched 1.0.0.
    let tool_site = home.join(".local/pipx/venvs/sometool/lib/python3.12/site-packages");
    let tool_copy = install_dupkit(&tool_site);
    std::fs::write(&tool_copy, PATCHED).unwrap();

    let path = format!("{}:/usr/bin:/bin", bin.display());
    let env = [("PATH", path.as_str()), ("HOME", home.to_str().unwrap())];
    let remedy = "`socket-patch rollback pkg:pypi/dupkit@1.0.0 -g --ecosystems pypi`";

    let (code, _stdout, stderr) = run(
        &project,
        &["apply", "--offline", "--ecosystems", "pypi"],
        &env,
    );
    assert_eq!(code, 0, "a stale patch must not fail the run:\n{stderr}");
    assert!(
        stderr.contains("Warning: 1 manifest patch is stale")
            && stderr.contains(&format!(
                "A copy of pkg:pypi/dupkit@1.0.0 on this machine is still patched: run {remedy}"
            ))
            && !stderr.contains("scan --prune"),
        "{stderr}"
    );

    let (code, stdout, stderr) = run(
        &project,
        &["apply", "--offline", "--ecosystems", "pypi", "--json"],
        &env,
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let json = envelope(&stdout, &stderr);
    let events = json["events"].as_array().cloned().unwrap_or_default();
    assert!(
        events.iter().any(|e| e["purl"] == PURL
            && e["action"] == "skipped"
            && e["errorCode"] == "patch_stale"
            && e["reason"].as_str().is_some_and(|r| r.contains(remedy))),
        "{json:#}"
    );

    // The remedy as printed.
    let (code, stdout, stderr) = run(
        &project,
        &["rollback", PURL, "-g", "--ecosystems", "pypi", "--offline"],
        &env,
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&tool_copy).unwrap(), ORIGINAL);
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(project.join(".socket/manifest.json")).unwrap())
            .unwrap();
    assert!(manifest["patches"].get(PURL).is_none(), "{manifest:#}");
    assert_eq!(
        std::fs::read(system_site.join(FILE)).unwrap(),
        ORIGINAL,
        "the version the project uses is never touched"
    );
}

/// When a scan finds nothing because every package in the interpreter on
/// `PATH` was left out as not the project's, it says so: "install first"
/// alone would send the user to install what is already there.
#[cfg(unix)]
#[test]
fn an_empty_scan_says_when_installed_packages_were_left_out_as_undeclared() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let project = root.join("work");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("requirements.txt"), "# no dependencies\n").unwrap();
    let system_site = root.join("usr/lib/python3/dist-packages");
    std::fs::create_dir_all(&system_site).unwrap();
    let bin = root.join("bin");
    stub_python(&bin, &[&system_site]);
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let env = [("PATH", path.as_str()), ("HOME", home.to_str().unwrap())];
    let scan = || {
        run(
            &project,
            &["scan", "--mode", "agent", "--ecosystems", "pypi"],
            &env,
        )
    };

    // An interpreter with nothing installed: the plain message.
    let (code, stdout, stderr) = scan();
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("No pypi packages found."), "{stdout}");

    install_dupkit(&system_site);
    let (code, stdout, stderr) = scan();
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains(
            "No packages found: the 1 package installed in the Python on PATH is not one this \
             project declares."
        ),
        "{stdout}"
    );

    // Once the project declares it, it is scanned like any other.
    std::fs::write(project.join("requirements.txt"), "dupkit\n").unwrap();
    let (_, stdout, _) = scan();
    assert!(!stdout.contains("No packages found"), "{stdout}");
}

/// Install `dupkit 2.0.0` into `site`: the version a project moved to, or
/// one the rest of the machine installed.
#[cfg(unix)]
fn install_dupkit_2(site: &Path) {
    let dist = site.join("dupkit-2.0.0.dist-info");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(
        dist.join("METADATA"),
        "Metadata-Version: 2.1\nName: dupkit\nVersion: 2.0.0\n",
    )
    .unwrap();
    std::fs::create_dir_all(site.join("dupkit")).unwrap();
    std::fs::write(site.join(FILE), ORIGINAL).unwrap();
}

/// A project with a record for `dupkit 1.0.0`, read from an interpreter on
/// `PATH` that holds `dupkit 2.0.0` and is shared with the rest of the
/// machine.
#[cfg(unix)]
struct SharedInterpreter {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    path: String,
    home: String,
}

#[cfg(unix)]
impl SharedInterpreter {
    fn new(requirements: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let project = root.join("work");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("requirements.txt"), requirements).unwrap();
        stage_patch(&project);
        let system_site = root.join("usr/lib/python3/dist-packages");
        install_dupkit_2(&system_site);
        let bin = root.join("bin");
        stub_python(&bin, &[&system_site]);
        Self {
            path: format!("{}:/usr/bin:/bin", bin.display()),
            home: home.to_str().unwrap().to_string(),
            project,
            _tmp: tmp,
        }
    }

    /// A venv of the project under `env/`, a name the run does not look
    /// for, holding the `dupkit 1.0.0` the record patches. Returns the
    /// module file the patch rewrites.
    fn with_venv_under_env(&self) -> PathBuf {
        let venv = self.project.join("env");
        let module = install_dupkit(&venv_site_packages(&venv));
        std::fs::write(
            venv.join("pyvenv.cfg"),
            "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.12.0\n",
        )
        .unwrap();
        module
    }

    fn run(&self, args: &[&str], extra: &[(&str, &str)]) -> (i32, String, String) {
        let mut env = vec![("PATH", self.path.as_str()), ("HOME", self.home.as_str())];
        env.extend_from_slice(extra);
        run(&self.project, args, &env)
    }
}

#[cfg(unix)]
const NOT_INSTALLED: &str = "Error: The targeted manifest patch matched no installed package";

/// #2583: the project's venv is under `env/` and the step did not activate
/// it, so the run reads the interpreter on `PATH`, which the rest of the
/// machine shares. Another version of a recorded package there is no sign
/// the project moved: its venv still holds the recorded one. `apply` must
/// not call the record stale and name the prune that deletes it. It fails
/// as it does when nothing is installed, which names the real cause. With
/// the venv activated the same record is applied.
#[cfg(unix)]
#[test]
fn another_version_in_the_interpreter_on_path_leaves_the_record_of_an_unread_venv() {
    for requirements in ["# no dependencies\n", "dupkit>=1.0\n"] {
        let fixture = SharedInterpreter::new(requirements);
        let venv_copy = fixture.with_venv_under_env();

        let (code, _stdout, stderr) = fixture.run(&["apply", "--offline"], &[]);
        assert!(
            !stderr.contains("stale") && !stderr.contains("scan --prune"),
            "{requirements:?}: the record is not stale:\n{stderr}"
        );
        assert!(
            stderr.contains(NOT_INSTALLED),
            "{requirements:?}:\n{stderr}"
        );
        assert_eq!(code, 1, "{requirements:?}:\n{stderr}");

        let (code, stdout, stderr) = fixture.run(&["apply", "--offline", "--json"], &[]);
        assert_eq!(code, 1, "{requirements:?}:\n{stdout}\n{stderr}");
        let json = envelope(&stdout, &stderr);
        let events = json["events"].as_array().cloned().unwrap_or_default();
        assert!(
            events.iter().any(|e| e["purl"] == PURL
                && e["action"] == "skipped"
                && e["errorCode"] == "package_not_installed"),
            "{requirements:?}: {json:#}"
        );

        let (code, stdout, stderr) = fixture.run(&["apply", "--check", "--offline"], &[]);
        assert_eq!(code, 0, "{requirements:?}:\n{stdout}\n{stderr}");
        assert!(
            !stderr.contains("stale") && !stdout.contains("stale"),
            "{requirements:?}:\n{stdout}\n{stderr}"
        );

        // The record is live: the venv's copy is what it patches.
        let venv = fixture.project.join("env");
        let (code, stdout, stderr) = fixture.run(
            &["apply", "--offline"],
            &[("VIRTUAL_ENV", venv.to_str().unwrap())],
        );
        assert_eq!(code, 0, "{requirements:?}:\n{stdout}\n{stderr}");
        assert_eq!(std::fs::read(&venv_copy).unwrap(), PATCHED);
    }
}

/// A manifest can hold several records for one release: a variant per
/// distribution, each under a qualified purl, in any spelling of the
/// version. The copy in the venv the run did not read keeps every one of
/// them live, not only the last one looked up.
#[cfg(unix)]
#[test]
fn every_variant_of_a_release_an_unread_venv_holds_stays_live() {
    let fixture = SharedInterpreter::new("dupkit>=1.0\n");
    fixture.with_venv_under_env();
    let path = fixture.project.join(".socket/manifest.json");
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let patches = manifest["patches"].as_object_mut().unwrap();
    let record = patches.remove(PURL).unwrap();
    let variants = [
        "pkg:pypi/dupkit@1.0.0?artifact_id=aaaa",
        "pkg:pypi/dupkit@1.0.0?artifact_id=bbbb",
        "pkg:pypi/Dupkit@1.0?artifact_id=cccc",
    ];
    for variant in variants {
        patches.insert(variant.to_string(), record.clone());
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();

    let (code, stdout, stderr) = fixture.run(&["apply", "--offline", "--json"], &[]);
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    let json = envelope(&stdout, &stderr);
    let events = json["events"].as_array().cloned().unwrap_or_default();
    for variant in variants {
        assert!(
            events.iter().any(|e| e["purl"] == variant
                && e["action"] == "skipped"
                && e["errorCode"] == "package_not_installed"),
            "{variant}: {json:#}"
        );
    }
    assert!(
        !events.iter().any(|e| e["errorCode"] == "patch_stale"),
        "{json:#}"
    );
}

/// A package the project does not declare is in the scan of a shared
/// interpreter only because the manifest records a patch for it. Its
/// version there may be the machine's, so the record is not its own
/// evidence of being stale: with no venv anywhere, the record stays "not
/// installed".
#[cfg(unix)]
#[test]
fn an_undeclared_package_in_the_interpreter_on_path_makes_no_record_stale() {
    let fixture = SharedInterpreter::new("# no dependencies\n");
    let (code, _stdout, stderr) = fixture.run(&["apply", "--offline"], &[]);
    assert!(!stderr.contains("stale"), "{stderr}");
    assert!(stderr.contains(NOT_INSTALLED), "{stderr}");
    assert_eq!(code, 1, "{stderr}");
}

/// The case the stale skip is for: a project with no environment of its
/// own declares the package, installs into the interpreter on `PATH`, and
/// has moved to another version there. The record is stale, the run does
/// not fail, and the prune is the remedy.
#[cfg(unix)]
#[test]
fn a_declared_package_that_moved_in_the_interpreter_on_path_is_stale() {
    let fixture = SharedInterpreter::new("dupkit>=1.0\n");
    let stale = |what: &str| {
        let (code, _stdout, stderr) = fixture.run(&["apply", "--offline"], &[]);
        assert_eq!(code, 0, "{what}:\n{stderr}");
        assert!(
            stderr.contains("Warning: 1 manifest patch is stale")
                && stderr.contains("  - pkg:pypi/dupkit@1.0.0 (2.0.0 is installed)")
                && stderr
                    .contains("Run `socket-patch scan --prune` to remove it from the manifest."),
            "{what}:\n{stderr}"
        );
    };
    stale("no environment in the project");

    // An environment in the project that the run does not read, and that
    // does not hold the recorded version, changes nothing: a docs venv.
    let docs = fixture.project.join("docs-env");
    std::fs::create_dir_all(venv_site_packages(&docs)).unwrap();
    std::fs::write(docs.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    stale("a venv without the package");
    install_dupkit_2(&venv_site_packages(&docs));
    stale("a venv with the version the project moved to");
}

/// A declaration counts wherever this crate can read it, whatever else
/// the file holds that it cannot: a `pyproject.toml` with a tool's own
/// dependency table, a requirements file with a line pip expands from the
/// environment.
#[cfg(unix)]
#[test]
fn a_declaration_counts_beside_a_table_or_a_line_that_is_not_read() {
    let stale = |fixture: &SharedInterpreter, what: &str| {
        let (code, _stdout, stderr) = fixture.run(&["apply", "--offline"], &[]);
        assert_eq!(code, 0, "{what}:\n{stderr}");
        assert!(
            stderr.contains("  - pkg:pypi/dupkit@1.0.0 (2.0.0 is installed)"),
            "{what}:\n{stderr}"
        );
    };

    let fixture = SharedInterpreter::new("");
    std::fs::remove_file(fixture.project.join("requirements.txt")).unwrap();
    std::fs::write(
        fixture.project.join("pyproject.toml"),
        "[project]\nname = \"app\"\nversion = \"1.0\"\ndependencies = [\"dupkit>=1.0\"]\n\
         [tool.hatch.envs.docs]\ndependencies = [\"sphinx\"]\n",
    )
    .unwrap();
    stale(&fixture, "a tool table");

    let fixture = SharedInterpreter::new(
        "--extra-index-url https://${PIP_TOKEN}@pypi.example/simple\ndupkit>=1.0\n",
    );
    stale(&fixture, "an expanded line");
}

/// A declaration the run does not read (a `setup.py`) beside the
/// requirements file takes nothing away from what that file declares: the
/// record of a package it names is stale as before. A package only the
/// `setup.py` could name is not known to be the project's.
#[cfg(unix)]
#[test]
fn a_requirements_file_declares_its_packages_beside_a_setup_py() {
    let fixture = SharedInterpreter::new("dupkit>=1.0\n");
    std::fs::write(fixture.project.join("setup.py"), "").unwrap();
    let (code, _stdout, stderr) = fixture.run(&["apply", "--offline"], &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("  - pkg:pypi/dupkit@1.0.0 (2.0.0 is installed)"),
        "{stderr}"
    );

    let fixture = SharedInterpreter::new("# no dependencies\n");
    std::fs::write(fixture.project.join("setup.py"), "").unwrap();
    let (code, _stdout, stderr) = fixture.run(&["apply", "--offline"], &[]);
    assert!(!stderr.contains("stale"), "{stderr}");
    assert_eq!(code, 1, "{stderr}");
}

/// `scan` follows the same rule as `apply`: it names the stale record of a
/// declared package that moved in the interpreter on `PATH`, and names
/// none for an undeclared package or beside a venv the run did not read.
#[cfg(unix)]
#[tokio::test]
async fn a_scan_takes_stale_evidence_from_the_interpreter_on_path_as_apply_does() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v0/orgs/test-org/patches/batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [],
            "canAccessPaidPatches": false,
        })))
        .mount(&mock)
        .await;
    let uri = mock.uri();
    let scan = |fixture: &SharedInterpreter| {
        fixture.run(
            &[
                "scan",
                "--ecosystems",
                "pypi",
                "--api-url",
                &uri,
                "--api-token",
                "fake-token-for-test",
                "--org",
                "test-org",
            ],
            &[],
        )
    };

    let moved = SharedInterpreter::new("dupkit>=1.0\n");
    let (code, stdout, stderr) = scan(&moved);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stderr.contains("  - pkg:pypi/dupkit@1.0.0 (the project uses 2.0.0)")
            && stderr.contains("Run `socket-patch scan --prune --ecosystems pypi`"),
        "{stderr}"
    );

    let undeclared = SharedInterpreter::new("# no dependencies\n");
    let (code, stdout, stderr) = scan(&undeclared);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(!stderr.contains("stale"), "undeclared:\n{stderr}");

    for requirements in ["# no dependencies\n", "dupkit>=1.0\n"] {
        let unread = SharedInterpreter::new(requirements);
        unread.with_venv_under_env();
        let (code, stdout, stderr) = scan(&unread);
        assert_eq!(code, 0, "{stdout}\n{stderr}");
        assert!(!stderr.contains("stale"), "{requirements:?}:\n{stderr}");
    }
}
