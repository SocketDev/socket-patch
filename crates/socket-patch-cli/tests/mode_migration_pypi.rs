//! PyPI vendored → hosted mode takeover (#328): `scan --mode hosted` over a
//! project socket-patch itself vendored must revert its own vendored wiring
//! (the per-purl `vendor --revert` machinery) and then redirect, leaving the
//! project FULLY hosted. Before the fix the takeover gate admitted only
//! cargo / npm / golang purls, so every PyPI hosted rewriter saw the
//! vendored source socket-patch wrote as a user-authored one and refused it
//! (`redirected: 0`, exit 0, the project left vendored).
//!
//! One lane per Python lock socket-patch vendors — requirements.txt,
//! Poetry, Pipenv, uv and Hatch. Hermetic: the vendored wheel is built
//! from the staged manifest by the prebuilt fixture server, and the hosted
//! API + hosted wheel are a wiremock.

#[path = "common/hermetic.rs"]
mod hermetic;
#[path = "prebuilt_common/mod.rs"]
mod prebuilt_common;

use std::io::Write as _;
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: &str = "test-org";
const UUID: &str = "5c3e1a2b-7d4f-4e6a-9b8c-1d2e3f4a5b6c";
const PURL: &str = "pkg:pypi/six@1.16.0";
const WHEEL: &str = "six-1.16.0-py2.py3-none-any.whl";
const ORIG: &[u8] = b"# six\nVERSION = '1.16.0'\n";
const PATCHED: &[u8] = b"# six\nVERSION = '1.16.0'\nSOCKET_PATCHED = 1\n";
const WHEEL_SHA: &str = "8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254";
const SDIST_SHA: &str = "1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926";

/// The hosted wheel: a pure-Python wheel carrying the patched module.
fn hosted_wheel() -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    for (name, content) in [
        ("six.py", PATCHED),
        (
            "six-1.16.0.dist-info/METADATA",
            b"Metadata-Version: 2.1\nName: six\nVersion: 1.16.0\n\n".as_slice(),
        ),
        (
            "six-1.16.0.dist-info/WHEEL",
            b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py2-none-any\nTag: py3-none-any\n"
                .as_slice(),
        ),
        (
            "six-1.16.0.dist-info/RECORD",
            b"six.py,,\nsix-1.16.0.dist-info/METADATA,,\nsix-1.16.0.dist-info/WHEEL,,\nsix-1.16.0.dist-info/RECORD,,\n"
                .as_slice(),
        ),
    ] {
        zip.start_file(name, opts).unwrap();
        zip.write_all(content).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// Stage `.socket/manifest.json` + the after-hash blob so `vendor` builds
/// the vendored wheel from the prebuilt fixture server, offline.
fn stage_manifest(root: &Path) {
    stage_manifest_with(root, UUID, PATCHED);
}

/// [`stage_manifest`] for patch `uuid` whose patched `six.py` is `patched`.
fn stage_manifest_with(root: &Path, uuid: &str, patched: &[u8]) {
    let after = compute_git_sha256_from_bytes(patched);
    let manifest = json!({ "patches": { PURL: {
        "uuid": uuid,
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": { "six.py": {
            "beforeHash": compute_git_sha256_from_bytes(ORIG),
            "afterHash": after,
        }},
        "vulnerabilities": {},
        "description": "pypi mode takeover fixture",
        "license": "MIT",
        "tier": "free"
    }}});
    let socket = root.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(after), patched).unwrap();
}

/// The built binary with every ambient `SOCKET_*` var scrubbed. An EMPTY
/// `VIRTUAL_ENV` keeps the installed-tree probes off the host's Python
/// (Ubuntu's apt ships a python3-six 1.16.0 whose bytes are not ours).
fn run_cli(root: &Path, args: &[&str], extra: &[(&str, &str)]) -> (i32, Value) {
    let mut json_args = args.to_vec();
    json_args.push("--json");
    let (code, stdout, stderr) = run_raw(root, &json_args, extra);
    let env = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    (code, env)
}

/// How many hosted pins a `scan --mode hosted --json` run wrote (or would
/// write, on a dry run): its `applied` / `verified` hosted events.
fn hosted_pinned(env: &Value) -> u64 {
    env["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| {
            e["details"]["mode"] == "hosted"
                && (e["action"] == "applied" || e["action"] == "verified")
        })
        .count() as u64
}

/// A hosted run's skips as `{purl, uuid, reason, detail}` rows: its
/// `skipped` hosted events (`reason` = the `errorCode`, `detail` = the
/// event's `reason`).
fn hosted_skipped(env: &Value) -> Vec<Value> {
    env["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["details"]["mode"] == "hosted" && e["action"] == "skipped")
        .map(|e| {
            serde_json::json!({
                "purl": e["purl"], "uuid": e["uuid"],
                "reason": e["errorCode"], "detail": e["reason"],
            })
        })
        .collect()
}

/// [`run_cli`] without `--json`: `(exit code, stdout, stderr)`.
fn run_raw(root: &Path, args: &[&str], extra: &[(&str, &str)]) -> (i32, String, String) {
    let venv = root.join("../empty-venv");
    std::fs::create_dir_all(venv.join(if cfg!(windows) {
        "Lib/site-packages"
    } else {
        "lib/python3.11/site-packages"
    }))
    .unwrap();
    let mut cmd = hermetic::binary_command();
    cmd.args(args).arg("--cwd").arg(root).current_dir(root);
    cmd.env("VIRTUAL_ENV", &venv)
        .env("PIPENV_IGNORE_VIRTUALENVS", "0")
        .envs(extra.iter().copied());
    let fixture = (args.first() == Some(&"vendor")).then(|| {
        let server = prebuilt_common::Server::project(root);
        server.command(&mut cmd);
        server
    });
    let out = cmd.output().expect("spawn socket-patch");
    drop(fixture);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The hosted API: discovery (`batch` / `by-package`), the grant naming the
/// hosted wheel, and the wheel itself (its METADATA feeds the lock
/// rewriters) — or, with `wheel_served: false`, a 404 for it. Returns the
/// hosted URL.
async fn mount_hosted_api(server: &MockServer, wheel_served: bool) -> String {
    mount_hosted_api_serving(server, wheel_served, WHEEL).await
}

/// [`mount_hosted_api`] with the grant naming the wheel file `wheel_name`.
async fn mount_hosted_api_serving(
    server: &MockServer,
    wheel_served: bool,
    wheel_name: &str,
) -> String {
    let wheel = hosted_wheel();
    let sha = hex::encode(Sha256::digest(&wheel));
    let route =
        format!("/patch/pypi/six/1.16.0/33333333-3333-4333-8333-333333333333/{UUID}/{wheel_name}");
    let hosted_url = format!("{}{route}", server.uri());
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{ "purl": PURL, "patches": [{
                "uuid": UUID, "purl": PURL, "tier": "free", "cveIds": [], "ghsaIds": [],
                "severity": "high", "title": "pypi takeover fixture"
            }]}],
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
                "uuid": UUID, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": { UUID: {
                "status": "granted", "url": hosted_url, "purl": PURL,
                "artifacts": [{ "kind": "tarball", "url": hosted_url,
                                "integrity": { "sha256": sha } }],
                "registryOverride": null
            }}
        })))
        .mount(server)
        .await;
    let wheel_response = if wheel_served {
        ResponseTemplate::new(200).set_body_bytes(wheel)
    } else {
        ResponseTemplate::new(404)
    };
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(wheel_response)
        .mount(server)
        .await;
    hosted_url
}

/// The patch API's record of `UUID` (the one [`stage_manifest`] stages):
/// plain `vendor` over a hosted pin ejects it, fetching the pinned UUID's
/// record from the API rather than reading the agent manifest.
async fn mount_patch_view(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uuid": UUID,
            "purl": PURL,
            "publishedAt": "2026-01-01T00:00:00Z",
            "files": { "six.py": {
                "beforeHash": compute_git_sha256_from_bytes(ORIG),
                "afterHash": compute_git_sha256_from_bytes(PATCHED),
            }},
            "vulnerabilities": {},
            "description": "pypi mode takeover fixture",
            "license": "MIT",
            "tier": "free"
        })))
        .mount(server)
        .await;
}

/// The flags pointing a `vendor` eject's record fetch at `uri`.
fn api_args(uri: &str) -> [&str; 6] {
    ["--api-url", uri, "--org", ORG, "--api-token", "fake-token"]
}

/// Stage the manifest and vendor the project; `files` carry the wiring.
fn vendor_project(root: &Path, files: &[&str]) {
    stage_manifest(root);
    let (code, env) = run_cli(root, &["vendor"], &[]);
    assert_eq!(code, 0, "vendor: {env:#}");
    let vendored: Vec<String> = files
        .iter()
        .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
        .collect();
    assert!(
        vendored
            .iter()
            .any(|t| t.contains(&format!(".socket/vendor/pypi/{UUID}/"))),
        "vendored first: {vendored:#?}"
    );
}

/// `scan --mode hosted` against `server`.
fn hosted_scan(root: &Path, server: &MockServer) -> (i32, Value) {
    let uri = server.uri();
    run_cli(root, &hosted_scan_args(&uri), &[])
}

fn hosted_scan_args(uri: &str) -> Vec<&str> {
    vec![
        "scan",
        "--mode",
        "hosted",
        "--yes",
        "--api-url",
        uri,
        "--org",
        ORG,
        "--api-token",
        "fake-token",
        "--patch-server-url",
        uri,
    ]
}

/// Vendor the staged project, then `scan --mode hosted` over it: the
/// takeover must report `redirect_takeover_reverted_vendored`, redirect the
/// purl, and leave every wiring file hosted with no `.socket/vendor/`
/// reference or artifact behind. `files` are the project files that carry
/// the wiring.
async fn assert_vendored_to_hosted(root: &Path, files: &[&str]) {
    vendor_project(root, files);
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let (code, env) = hosted_scan(root, &server);
    assert_eq!(code, 0, "hosted scan over the vendored project: {env:#}");
    assert_eq!(hosted_pinned(&env), 1, "{env:#}");
    assert!(
        env.to_string()
            .contains("redirect_takeover_reverted_vendored"),
        "the takeover is surfaced: {env:#}"
    );
    let mut hosted_seen = false;
    for f in files {
        let text = std::fs::read_to_string(root.join(f)).unwrap();
        assert!(
            !text.contains(".socket/vendor/"),
            "{f}: no vendored residue after the takeover:\n{text}"
        );
        hosted_seen |= text.contains(&hosted_url);
    }
    assert!(hosted_seen, "the hosted wheel is wired into {files:?}");
    assert!(
        !root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
        "the vendored artifact is reclaimed"
    );
}

fn project() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("proj");
    std::fs::create_dir_all(&root).unwrap();
    (tmp, root)
}

const POETRY_LOCK: &str = r#"# This file is automatically @generated by Poetry 2.4.1 and should not be changed by hand.

[[package]]
name = "six"
version = "1.16.0"
description = "Python 2 and 3 compatibility utilities"
optional = false
python-versions = ">=2.7, !=3.0.*, !=3.1.*, !=3.2.*"
groups = ["main"]
files = [
    {file = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:WHEEL_SHA"},
    {file = "six-1.16.0.tar.gz", hash = "sha256:SDIST_SHA"},
]

[metadata]
lock-version = "2.1"
python-versions = ">=3.9"
content-hash = "4b42a89b7ff7b26511b06acdc458dbd85312e5083db8f212b017482bc68cdd01"
"#;

/// A requirements.txt project; returns its wiring files.
fn stage_requirements(root: &Path) -> &'static [&'static str] {
    std::fs::write(root.join("requirements.txt"), "idna==3.7\nsix==1.16.0\n").unwrap();
    &["requirements.txt"]
}

/// #1114: a Poetry or PDM project that declares no dependencies has a lock
/// with no packages, and installs its pins from requirements.txt. `vendor`
/// wires requirements.txt and leaves the lock alone. Before the fix it
/// routed to the tool lock and refused the package
/// (`pypi_poetry_lock_package_missing` / `pypi_pdm_lock_package_missing`,
/// "run `poetry lock` first", which writes the same empty lock again).
#[tokio::test]
async fn packageless_tool_lock_beside_requirements_vendors_requirements() {
    for (lock, content, pyproject) in [
        (
            "poetry.lock",
            "package = []\n\n[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\n",
            "[tool.poetry]\nname = \"proj\"\nversion = \"0.1.0\"\n",
        ),
        (
            "pdm.lock",
            "[metadata]\ngroups = [\"default\"]\nstrategy = [\"inherit_metadata\"]\n\
             lock_version = \"4.5.0\"\n",
            "[project]\nname = \"proj\"\nversion = \"0.1.0\"\n\n[tool.pdm]\n\
             distribution = false\n",
        ),
    ] {
        let (_tmp, root) = project();
        std::fs::write(root.join(lock), content).unwrap();
        std::fs::write(root.join("pyproject.toml"), pyproject).unwrap();
        let files = stage_requirements(&root);
        stage_manifest(&root);

        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 0, "{lock}: vendor: {env:#}");
        let requirements = std::fs::read_to_string(root.join(files[0])).unwrap();
        assert!(
            requirements.contains(&format!(".socket/vendor/pypi/{UUID}/"))
                && requirements.contains("# socket-patch vendor: six==1.16.0"),
            "{lock}: requirements.txt is wired: {requirements}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join(lock)).unwrap(),
            content,
            "{lock}: the package-less lock is left alone"
        );
        let text = env.to_string();
        assert!(
            !text.contains("lock_package_missing") && !text.contains("pypi_multiple_lockfiles"),
            "{lock}: {env:#}"
        );

        // The revert finds the wiring where vendor put it.
        let (code, env) = run_cli(&root, &["vendor", "--revert"], &[]);
        assert_eq!(code, 0, "{lock}: revert: {env:#}");
        assert_eq!(
            std::fs::read_to_string(root.join(files[0])).unwrap(),
            "idna==3.7\nsix==1.16.0\n",
            "{lock}: revert restores the pin"
        );
    }
}

/// #765: a vendored requirements.txt picks up a superseding patch. The
/// manifest moves `six` from patch A to patch B (different patched bytes);
/// the next `vendor` must re-wire the requirements line to B's wheel in
/// place, remove A's uuid dir (`vendor_stale_artifact_removed`) and exit 0.
/// Before the fix it failed `pypi_requirements_already_vendored` (exit 1)
/// and pip kept installing patch A. `vendor --revert` afterwards restores
/// the user's original pin, so the carried-over ledger record is intact.
#[tokio::test]
async fn requirements_vendored_revendors_superseding_patch() {
    const UUID_B: &str = "5c3e1a2b-7d4f-4e6a-9b8c-1d2e3f4a5b6d";
    const PATCHED_B: &[u8] = b"# six\nVERSION = '1.16.0'\nSOCKET_PATCHED = 2\n";
    for original in [
        "idna==3.7\nsix==1.16.0\n".to_string(),
        format!(
            "idna==3.7 --hash=sha256:{}\nsix==1.16.0 ; python_version >= \"3\" \\\n    --hash=sha256:{WHEEL_SHA}\n",
            "1".repeat(64)
        ),
    ] {
        let (_tmp, root) = project();
        std::fs::write(root.join("requirements.txt"), &original).unwrap();
        vendor_project(&root, &["requirements.txt"]);
        let wired_a = std::fs::read_to_string(root.join("requirements.txt")).unwrap();

        stage_manifest_with(&root, UUID_B, PATCHED_B);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 0, "re-vendor to the superseding patch: {env:#}");
        let rendered = env.to_string();
        assert!(
            !rendered.contains("pypi_requirements_already_vendored"),
            "{env:#}"
        );
        assert!(
            rendered.contains("vendor_stale_artifact_removed"),
            "patch A's artifact is reclaimed: {env:#}"
        );
        let wired_b = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
        assert!(!wired_b.contains(UUID), "uuid A is gone:\n{wired_b}");
        assert_eq!(
            wired_b.matches(&format!(".socket/vendor/pypi/{UUID_B}/")).count(),
            1,
            "one six line, on patch B:\n{wired_b}"
        );
        assert_eq!(
            wired_b.lines().count(),
            wired_a.lines().count(),
            "re-wired in place:\n{wired_a}\n{wired_b}"
        );
        assert_eq!(
            wired_b.contains("--hash="),
            original.contains("--hash="),
            "hash mode kept:\n{wired_b}"
        );
        assert!(!root.join(format!(".socket/vendor/pypi/{UUID}")).exists());
        let wheel_b = wired_b
            .split_whitespace()
            .find(|t| t.contains(UUID_B))
            .unwrap();
        assert!(root.join(wheel_b).is_file(), "patch B's wheel: {wheel_b}");
        let ledger = std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap();
        assert!(ledger.contains(UUID_B) && !ledger.contains(UUID), "{ledger}");

        // Re-running is settled: in sync, nothing rewritten.
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 0, "{env:#}");
        assert_eq!(
            std::fs::read_to_string(root.join("requirements.txt")).unwrap(),
            wired_b
        );

        let (code, env) = run_cli(&root, &["vendor", "--revert"], &[]);
        assert_eq!(code, 0, "revert after the re-vendor: {env:#}");
        assert_eq!(
            std::fs::read_to_string(root.join("requirements.txt")).unwrap(),
            original,
            "the user's own pin is restored"
        );
        assert!(!root.join(format!(".socket/vendor/pypi/{UUID_B}")).exists());
    }
}

#[tokio::test]
async fn requirements_vendored_to_hosted() {
    let (_tmp, root) = project();
    let files = stage_requirements(&root);
    assert_vendored_to_hosted(&root, files).await;
}

#[tokio::test]
async fn requirements_sole_pin_vendored_to_hosted() {
    let (_tmp, root) = project();
    std::fs::write(root.join("requirements.txt"), "six==1.16.0\n").unwrap();
    assert_vendored_to_hosted(&root, &["requirements.txt"]).await;
}

/// #740: a sibling requirements file that reads the root requirements.txt
/// as `-c` constraints breaks on pip 20.3.x / 21.0.x once the root pin is a
/// link ("Links are not allowed as constraints"). Both writers still
/// rewrite the pin, but now name every such reader in a warning: hosted
/// `redirect_requirements_constraints_link`, vendored (dry run and wet)
/// `vendor_requirements_constraints_link`. A line that names the file as
/// `-r` (or `-r` after `-c`, which pip follows instead) is not a reader,
/// and a project with no reader gets no warning.
#[tokio::test]
async fn requirements_read_as_constraints_warn_in_both_modes() {
    fn stage(root: &Path, readers: bool) {
        std::fs::write(root.join("requirements.txt"), "six==1.16.0\n").unwrap();
        std::fs::write(root.join("include.txt"), "-r requirements.txt\n").unwrap();
        std::fs::write(
            root.join("both.txt"),
            "-c requirements.txt -r requirements.txt\n",
        )
        .unwrap();
        if readers {
            std::fs::write(
                root.join("requirements-dev.txt"),
                "-c requirements.txt\nidna==3.7\n",
            )
            .unwrap();
            std::fs::create_dir_all(root.join("requirements")).unwrap();
            std::fs::write(
                root.join("requirements/test.txt"),
                "--constraint=../requirements.txt  # pins\n",
            )
            .unwrap();
        }
    }
    fn reported(env: &Value, code: &str) -> Vec<String> {
        let mut readers: Vec<String> = Vec::new();
        let mut walk = vec![env];
        while let Some(v) = walk.pop() {
            match v {
                Value::Object(map) => {
                    if ["code", "errorCode"]
                        .iter()
                        .any(|key| map.get(*key).and_then(Value::as_str) == Some(code))
                    {
                        let text = v.to_string();
                        for reader in [
                            "requirements-dev.txt",
                            "requirements/test.txt",
                            "both.txt",
                            "include.txt",
                        ] {
                            if text.contains(&format!("{reader} reads requirements.txt")) {
                                readers.push(reader.to_string());
                            }
                        }
                        assert!(
                            text.contains("Links are not allowed as constraints"),
                            "{text}"
                        );
                    }
                    walk.extend(map.values());
                }
                Value::Array(items) => walk.extend(items),
                _ => {}
            }
        }
        readers.sort();
        readers
    }
    let expected = vec![
        "requirements-dev.txt".to_string(),
        "requirements/test.txt".to_string(),
    ];
    for readers in [true, false] {
        let want = if readers {
            expected.clone()
        } else {
            Vec::new()
        };

        let (_tmp, root) = project();
        stage(&root, readers);
        let server = MockServer::start().await;
        mount_hosted_api(&server, true).await;
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "{env:#}");
        assert_eq!(
            hosted_pinned(&env),
            1,
            "the pin is still redirected: {env:#}"
        );
        assert_eq!(
            reported(&env, "redirect_requirements_constraints_link"),
            want,
            "{env:#}"
        );
        // A re-run rewrites nothing; the URL pin still breaks the readers.
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "{env:#}");
        assert_eq!(
            reported(&env, "redirect_requirements_constraints_link"),
            want,
            "re-run: {env:#}"
        );

        let (_tmp, root) = project();
        stage(&root, readers);
        stage_manifest(&root);
        let (code, env) = run_cli(&root, &["vendor", "--dry-run"], &[]);
        assert_eq!(code, 0, "{env:#}");
        assert_eq!(
            reported(&env, "vendor_requirements_constraints_link"),
            want,
            "dry run: {env:#}"
        );
        assert!(
            !readers || env.to_string().contains("would pin six==1.16.0"),
            "{env:#}"
        );
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 0, "{env:#}");
        assert!(std::fs::read_to_string(root.join("requirements.txt"))
            .unwrap()
            .contains(&format!(".socket/vendor/pypi/{UUID}/")));
        assert_eq!(
            reported(&env, "vendor_requirements_constraints_link"),
            want,
            "{env:#}"
        );
        assert!(
            !readers || env.to_string().contains("now pins six==1.16.0"),
            "{env:#}"
        );
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 0, "{env:#}");
        assert_eq!(
            reported(&env, "vendor_requirements_constraints_link"),
            want,
            "in-sync re-run: {env:#}"
        );
        // An in-sync run that rebuilds a missing wheel keeps the wiring too.
        std::fs::remove_dir_all(root.join(format!(".socket/vendor/pypi/{UUID}"))).unwrap();
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 0, "{env:#}");
        assert!(
            env["events"]
                .as_array()
                .is_some_and(|events| events.iter().any(|e| e["action"] == "rebuilt")),
            "{env:#}"
        );
        assert_eq!(
            reported(&env, "vendor_requirements_constraints_link"),
            want,
            "in-sync rebuild: {env:#}"
        );
    }
}

/// #410: a requirements.txt in which every requirement is the hosted pin
/// (a lone `six==1.16.0`, or one beside `-e .`) can be unwound again.
/// Hosted `rollback`, `remove` and the hosted → vendored takeover restore
/// the pin to its unhashed registry spelling. Before the fix they all
/// refused: no other line said whether the original used `--hash`.
async fn assert_all_hosted_requirements_unwind(pristine: &str) {
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let uri = server.uri();
    for unwind in [
        vec!["rollback", "--yes", "--offline"],
        vec!["remove", PURL, "--yes", "--offline"],
        // The fixture server builds the vendored wheel.
        vec!["vendor"],
    ] {
        let (_tmp, root) = project();
        std::fs::write(root.join("requirements.txt"), pristine).unwrap();
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "hosted scan: {env:#}");
        assert_eq!(hosted_pinned(&env), 1, "{env:#}");
        let wired = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
        assert!(wired.contains(&hosted_url), "hosted first:\n{wired}");

        if unwind[0] == "vendor" {
            stage_manifest(&root);
            // `--patch-server-url` (which names the hosted origin) also
            // moves the vendored download onto this server; the eject
            // fetches the pinned record from its API.
            prebuilt_common::mount_project(&server, &root).await;
            mount_patch_view(&server).await;
        }
        let mut args = unwind.clone();
        args.extend(["--patch-server-url", uri.as_str()]);
        if unwind[0] == "vendor" {
            args.extend(api_args(&uri));
        }
        let (code, env) = run_cli(&root, &args, &[]);
        assert_eq!(code, 0, "{unwind:?} over {pristine:?}: {env:#}");
        let after = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
        if unwind[0] == "vendor" {
            assert!(
                after.contains(&format!(".socket/vendor/pypi/{UUID}/"))
                    && !after.contains(&hosted_url),
                "the eject leaves the project vendored:\n{after}"
            );
        } else {
            assert_eq!(after, pristine, "{unwind:?} restores the pristine file");
        }
    }
}

#[tokio::test]
async fn requirements_sole_hosted_pin_unwinds() {
    assert_all_hosted_requirements_unwind("six==1.16.0\n").await;
}

#[tokio::test]
async fn requirements_editable_beside_hosted_pin_unwinds() {
    assert_all_hosted_requirements_unwind("-e .\nsix==1.16.0\n").await;
}

/// A Poetry project; returns its wiring files.
fn stage_poetry(root: &Path) -> &'static [&'static str] {
    std::fs::write(
        root.join("pyproject.toml"),
        "[tool.poetry]\nname = \"demo\"\nversion = \"0.1.0\"\ndescription = \"\"\nauthors = [\"x <x@x>\"]\npackage-mode = false\n\n[tool.poetry.dependencies]\npython = \">=3.9\"\nsix = \"1.16.0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("poetry.lock"),
        POETRY_LOCK
            .replace("WHEEL_SHA", WHEEL_SHA)
            .replace("SDIST_SHA", SDIST_SHA),
    )
    .unwrap();
    &["poetry.lock", "pyproject.toml"]
}

/// [`stage_poetry`] with CRLF line endings.
fn stage_poetry_crlf(root: &Path) -> &'static [&'static str] {
    let files = stage_poetry(root);
    for f in files {
        let text = std::fs::read_to_string(root.join(f)).unwrap();
        std::fs::write(root.join(f), text.replace('\n', "\r\n")).unwrap();
    }
    files
}

#[tokio::test]
async fn poetry_vendored_to_hosted() {
    let (_tmp, root) = project();
    let files = stage_poetry(&root);
    assert_vendored_to_hosted(&root, files).await;
}

/// What `poetry lock --no-update` by Poetry 1.8.5 makes of a lock 2.1
/// written by Poetry 2.4.1: the same units without `groups`, as lock 2.0.
fn relock_with_poetry_1_8(root: &Path) {
    let lock = std::fs::read_to_string(root.join("poetry.lock")).unwrap();
    let relocked = relock_text(&lock);
    assert_ne!(relocked, lock, "the re-lock re-renders the unit");
    std::fs::write(root.join("poetry.lock"), relocked).unwrap();
}

fn relock_text(lock: &str) -> String {
    lock.replace("Poetry 2.4.1", "Poetry 1.8.5")
        .replace("groups = [\"main\"]\n", "")
        .replace("lock-version = \"2.1\"", "lock-version = \"2.0\"")
}

/// #1615: after a re-lock by another Poetry version, every unwind restores
/// the registry unit (in the re-lock's rendering) and reclaims the
/// artifact, instead of drift-keeping it forever.
#[tokio::test]
async fn poetry_unwinds_after_a_relock_by_another_poetry_version() {
    for unwind in [
        vec!["vendor", "--revert"],
        vec!["rollback", "--yes", "--offline"],
        vec!["remove", PURL, "--yes", "--offline"],
    ] {
        let (_tmp, root) = project();
        let files = stage_poetry(&root);
        let pristine = std::fs::read_to_string(root.join("poetry.lock")).unwrap();
        vendor_project(&root, files);
        relock_with_poetry_1_8(&root);

        let (code, env) = run_cli(&root, &unwind, &[]);
        assert_eq!(code, 0, "{unwind:?}: {env:#}");
        assert!(
            !env.to_string().contains("vendor_lock_entry_drifted"),
            "{unwind:?}: {env:#}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("poetry.lock")).unwrap(),
            relock_text(&pristine),
            "{unwind:?}: the registry unit as Poetry 1.8.5 renders it"
        );
        assert!(
            !root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
            "{unwind:?}: the vendored artifact is reclaimed"
        );
    }
}

/// #1615: the vendored -> hosted takeover reverts the re-locked unit too.
#[tokio::test]
async fn poetry_vendored_to_hosted_after_a_relock() {
    let (_tmp, root) = project();
    let files = stage_poetry(&root);
    vendor_project(&root, files);
    relock_with_poetry_1_8(&root);
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(hosted_pinned(&env), 1, "{env:#}");
    let lock = std::fs::read_to_string(root.join("poetry.lock")).unwrap();
    assert!(
        !lock.contains(".socket/vendor/") && lock.contains(&hosted_url),
        "{lock}"
    );
    assert!(!root.join(format!(".socket/vendor/pypi/{UUID}")).exists());
}

const PIPFILE: &str = "[[source]]\nurl = \"https://pypi.org/simple\"\nverify_ssl = true\nname = \"pypi\"\n\n[packages]\nsix = \"==1.16.0\"\n\n[requires]\npython_version = \"3.11\"\n";

/// A Pipenv project; returns its wiring files.
fn stage_pipenv(root: &Path) -> &'static [&'static str] {
    std::fs::write(root.join("Pipfile"), PIPFILE).unwrap();
    let lock = json!({
        "_meta": {
            "hash": { "sha256": "ab".repeat(32) },
            "pipfile-spec": 6,
            "requires": { "python_version": "3.11" },
            "sources": [{ "name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true }]
        },
        "default": {
            "six": {
                "hashes": [format!("sha256:{WHEEL_SHA}"), format!("sha256:{SDIST_SHA}")],
                "index": "pypi",
                "markers": "python_version >= '2.7' and python_version not in '3.0, 3.1, 3.2'",
                "version": "==1.16.0"
            }
        },
        "develop": {}
    });
    let mut text = serde_json::to_string_pretty(&lock).unwrap();
    text.push('\n');
    std::fs::write(root.join("Pipfile.lock"), text).unwrap();
    &["Pipfile.lock"]
}

#[tokio::test]
async fn pipenv_vendored_to_hosted() {
    let (_tmp, root) = project();
    let files = stage_pipenv(&root);
    assert_vendored_to_hosted(&root, files).await;
}

/// A vendored Pipenv project beside a requirements `-r` include the hosted
/// rewriter does not reach (the #567 shape). The attribution gate would
/// veto the Pipfile.lock pin as contested, but a wet takeover has already
/// reverted the vendored wiring by then: dropping it would strand the
/// package on the unpatched registry release (exit 1) while the dry run
/// reported success. A takeover keeps the rewriters' verdict, so the dry
/// run and the wet run agree and the package is never left unpatched.
#[tokio::test]
async fn pipenv_takeover_beside_an_unreached_include_is_never_stranded() {
    let (_tmp, root) = project();
    let files = stage_pipenv(&root);
    vendor_project(&root, files);
    std::fs::write(root.join("requirements.txt"), "-r req/base.txt\n").unwrap();
    std::fs::create_dir_all(root.join("req")).unwrap();
    std::fs::write(root.join("req/base.txt"), "six==1.16.0\n").unwrap();
    let vendored_lock = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let uri = server.uri();

    let mut dry = hosted_scan_args(&uri);
    dry.push("--dry-run");
    let (dry_code, dry_env) = run_cli(&root, &dry, &[]);
    assert_eq!(
        std::fs::read_to_string(root.join("Pipfile.lock")).unwrap(),
        vendored_lock,
        "a dry run writes nothing"
    );

    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(code, 0, "the takeover is not stranded: {env:#}");
    assert!(
        !env.to_string().contains("redirect_takeover_unpatched"),
        "{env:#}"
    );
    assert_eq!(hosted_pinned(&env), 1, "{env:#}");
    let lock = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    assert!(
        lock.contains(&hosted_url),
        "six is pinned to the patch:\n{lock}"
    );
    assert!(!lock.contains(".socket/vendor/"), "{lock}");
    assert_eq!(
        (dry_code, hosted_pinned(&dry_env)),
        (code, hosted_pinned(&env)),
        "the dry run predicts the wet run: {dry_env:#}"
    );
}

/// #567 without a takeover: the Pipfile.lock pin the hosted rewriter would
/// land is contested by an `-r` include it does not reach, so the patch is
/// left out — reported as a hosted `skipped` event with `errorCode` `redirect_unattributable`
/// with discovery's finding — nothing is written and the exit code is 0.
#[tokio::test]
async fn pipenv_redirect_beside_an_unreached_include_is_skipped_unattributable() {
    let (_tmp, root) = project();
    stage_pipenv(&root);
    std::fs::write(root.join("requirements.txt"), "-r req/base.txt\n").unwrap();
    std::fs::create_dir_all(root.join("req")).unwrap();
    std::fs::write(root.join("req/base.txt"), "six==1.16.0\n").unwrap();
    let pristine = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;

    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(
        code, 0,
        "an unattributable pin is a skip, not a failure: {env:#}"
    );
    assert_eq!(hosted_pinned(&env), 0, "{env:#}");
    let skipped = hosted_skipped(&env);
    assert_eq!(skipped.len(), 1, "{env:#}");
    assert_eq!(skipped[0]["purl"], PURL, "{env:#}");
    assert_eq!(skipped[0]["reason"], "redirect_unattributable", "{env:#}");
    assert!(
        skipped[0]["detail"]
            .as_str()
            .is_some_and(|d| d.contains("req/base.txt")),
        "the detail names the contesting file: {env:#}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Pipfile.lock")).unwrap(),
        pristine,
        "nothing is written for it"
    );
}

/// A superseding patch for the same release (a fixed patch, or one
/// covering more CVEs).
const UUID_B: &str = "6d4f2b3c-8e5a-4f7b-9c9d-2e3f4a5b6c7d";
const PATCHED_B: &[u8] = b"# six\nVERSION = '1.16.0'\nSOCKET_PATCHED = 2\n";

/// A virtualenv whose six was installed from the vendored wheel of patch
/// A (`pipenv sync` after the first vendor): its files are A's patched
/// bytes, not the pristine release patch B is diffed against.
fn venv_installed_from_patch_a(venv: &Path) {
    // The crawler looks for `Lib\site-packages` in a Windows venv.
    let site = venv.join(if cfg!(windows) {
        "Lib/site-packages"
    } else {
        "lib/python3.11/site-packages"
    });
    let dist = site.join("six-1.16.0.dist-info");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(site.join("six.py"), PATCHED).unwrap();
    std::fs::write(
        dist.join("METADATA"),
        "Metadata-Version: 2.1\nName: six\nVersion: 1.16.0\n\n",
    )
    .unwrap();
    std::fs::write(
        dist.join("WHEEL"),
        "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py2-none-any\nTag: py3-none-any\n",
    )
    .unwrap();
    std::fs::write(dist.join("INSTALLER"), "pip\n").unwrap();
    std::fs::write(
        dist.join("RECORD"),
        "six.py,,\nsix-1.16.0.dist-info/METADATA,,\nsix-1.16.0.dist-info/WHEEL,,\nsix-1.16.0.dist-info/INSTALLER,,\nsix-1.16.0.dist-info/RECORD,,\n",
    )
    .unwrap();
}

/// #769: a Pipenv project vendored at patch A moves to the superseding
/// patch B when the manifest offers it, as the `would_revendor` preview
/// and the CLI contract promise, whether the checkout is lock-only or its
/// venv was installed from A's vendored wheel. Pipfile.lock is rewired to
/// B, A's artifact is swept, and reverting B restores the registry pin.
#[tokio::test]
async fn pipenv_revendors_to_a_superseding_patch() {
    for venv_present in [false, true] {
        let lane = if venv_present {
            "venv from A"
        } else {
            "lock-only"
        };
        let (_tmp, root) = project();
        stage_pipenv(&root);
        let registry = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
        vendor_project(&root, &["Pipfile.lock"]);

        let venv = root.join("../patched-venv");
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if venv_present {
            venv_installed_from_patch_a(&venv);
            extra.push(("VIRTUAL_ENV", venv.to_str().unwrap()));
        }
        stage_manifest_with(&root, UUID_B, PATCHED_B);
        let (code, env) = run_cli(&root, &["vendor"], &extra);
        assert_eq!(code, 0, "{lane}: re-vendor to B: {env:#}");
        assert!(
            env.to_string().contains("vendor_stale_artifact_removed"),
            "{lane}: A's artifact is swept: {env:#}"
        );
        let lock = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
        assert!(
            lock.contains(&format!(".socket/vendor/pypi/{UUID_B}/")) && !lock.contains(UUID),
            "{lane}: Pipfile.lock is rewired to B:\n{lock}"
        );
        assert!(!root.join(format!(".socket/vendor/pypi/{UUID}")).exists());
        let wheels: Vec<_> = std::fs::read_dir(root.join(format!(".socket/vendor/pypi/{UUID_B}")))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".whl"))
            .collect();
        assert_eq!(wheels.len(), 1, "{lane}: B's wheel is vendored");

        let (code, env) = run_cli(&root, &["vendor", "--revert"], &extra);
        assert_eq!(code, 0, "{lane}: revert B: {env:#}");
        let reverted: Value =
            serde_json::from_str(&std::fs::read_to_string(root.join("Pipfile.lock")).unwrap())
                .unwrap();
        let registry: Value = serde_json::from_str(&registry).unwrap();
        assert_eq!(
            reverted, registry,
            "{lane}: revert restores the registry pin"
        );
    }
}

/// The patch of the sdist of the release [`UUID_B`] patches the wheel of.
const UUID_B_SDIST: &str = "7e5a3c4d-9f6b-4a8c-8dae-3f4a5b6c7d8e";

/// Replace the staged manifest's one record with a copy of it for each of
/// `artifacts` (`?artifact_id=` and the uuid of that artifact's patch), as
/// a release with a record per artifact has. Returns the records' purls.
fn split_manifest_record(root: &Path, artifacts: &[(&str, &str)]) -> Vec<String> {
    let path = root.join(".socket/manifest.json");
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let record = manifest["patches"][PURL].take();
    let mut records = serde_json::Map::new();
    for (id, uuid) in artifacts {
        let mut record = record.clone();
        record["uuid"] = json!(uuid);
        records.insert(format!("{PURL}?artifact_id={id}"), record);
    }
    let purls = records.keys().cloned().collect();
    manifest["patches"] = records.into();
    std::fs::write(&path, manifest.to_string()).unwrap();
    purls
}

/// #2289: a project patched in agent mode whose venv holds patch A's
/// bytes (or a file somebody edited), while the manifest names the
/// superseding patch B and nothing is vendored or hosted yet. The copy is
/// installed, and vendoring takes no file of it: `vendor` wires the
/// project to B's wheel, as it does on a checkout with no venv, and leaves
/// the venv alone. Before the fix it reported `package_not_installed`
/// ("no installed package found on disk") and exited 1.
///
/// The same holds for a release with a record for its wheel and one for
/// its sdist (`split`): the venv's `WHEEL` names the wheel the copy came
/// from, so the wheel's record is the copy's and is the one vendored.
#[tokio::test]
async fn an_installed_copy_at_other_bytes_is_vendored_not_called_missing() {
    let lanes: [(&str, StageFn); 4] = [
        ("requirements", stage_requirements),
        ("uv", stage_uv),
        ("poetry", stage_poetry),
        ("pipenv", stage_pipenv),
    ];
    for (lane, stage) in lanes {
        for (edited, split) in [(false, false), (true, false), (false, true), (true, true)] {
            let lane = format!("{lane}, edited: {edited}, split: {split}");
            let (_tmp, root) = project();
            let files = stage(&root);
            let venv = root.join("../agent-venv");
            venv_installed_from_patch_a(&venv);
            let six = venv
                .join(if cfg!(windows) {
                    "Lib/site-packages"
                } else {
                    "lib/python3.11/site-packages"
                })
                .join("six.py");
            if edited {
                std::fs::write(&six, "# edited by hand\n").unwrap();
            }
            let held = std::fs::read(&six).unwrap();
            let extra = [("VIRTUAL_ENV", venv.to_str().unwrap())];
            stage_manifest_with(&root, UUID_B, PATCHED_B);
            if split {
                split_manifest_record(
                    &root,
                    &[("py2-py3-none-any-whl", UUID_B), ("tar-gz", UUID_B_SDIST)],
                );
            }

            let (code, env) = run_cli(&root, &["vendor"], &extra);
            assert!(
                !env.to_string().contains("package_not_installed"),
                "{lane}: the installed copy is not reported missing: {env:#}"
            );
            assert_eq!(code, 0, "{lane}: vendor B: {env:#}");
            let wired: String = files
                .iter()
                .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
                .collect();
            assert!(
                wired.contains(&format!(".socket/vendor/pypi/{UUID_B}/")),
                "{lane}: wired to B's wheel:\n{wired}"
            );
            assert_eq!(std::fs::read(&six).unwrap(), held, "{lane}: the venv");

            let (code, env) = run_cli(&root, &["vendor"], &extra);
            assert_eq!(code, 0, "{lane}: the re-run: {env:#}");
            let again: String = files
                .iter()
                .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
                .collect();
            assert_eq!(again, wired, "{lane}: the re-run changes nothing");
        }
    }
}

/// #2289, the other half: a release with two records, neither made from
/// the wheel the installed copy came from (a platform wheel's and the
/// sdist's), and a copy that holds a file with content neither was made
/// for. Nothing says which record is the copy's, so nothing is vendored
/// and the run fails as before. The report names the copy and the file
/// for both records, and no longer says the package is not installed.
#[tokio::test]
async fn an_installed_copy_no_record_was_made_for_is_named_not_called_missing() {
    let (_tmp, root) = project();
    stage_requirements(&root);
    let before = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
    let venv = root.join("../edited-venv");
    venv_installed_from_patch_a(&venv);
    let site = venv.join(if cfg!(windows) {
        "Lib/site-packages"
    } else {
        "lib/python3.11/site-packages"
    });
    std::fs::write(site.join("six.py"), "# edited by hand\n").unwrap();
    let extra = [("VIRTUAL_ENV", venv.to_str().unwrap())];

    stage_manifest_with(&root, UUID_B, PATCHED_B);
    let records = split_manifest_record(
        &root,
        &[
            ("cp311-cp311-manylinux_2_28_x86_64-whl", UUID_B),
            ("tar-gz", UUID_B_SDIST),
        ],
    );

    let (code, env) = run_cli(&root, &["vendor"], &extra);
    assert_eq!(code, 1, "{env:#}");
    let events = env["events"].as_array().unwrap();
    for purl in &records {
        let event = events
            .iter()
            .find(|e| e["purl"] == purl.as_str())
            .unwrap_or_else(|| panic!("no event for {purl}: {env:#}"));
        let reason = event["reason"].as_str().unwrap_or_default();
        assert_eq!(event["errorCode"], "package_not_installed", "{event:#}");
        assert!(
            reason.contains("is installed")
                && reason.contains("nothing says which")
                && reason.contains("six.py there has neither")
                && reason.contains("site-packages")
                && !reason.contains("no installed package"),
            "{purl}: {reason}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(root.join("requirements.txt")).unwrap(),
        before,
        "nothing is wired"
    );
    assert!(!root.join(".socket/vendor").exists());

    let (code, stdout, stderr) = run_raw(&root, &["vendor"], &extra);
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.contains("is installed") && !stderr.contains("no installed package found"),
        "{stderr}"
    );
}

/// #1136: a Poetry project whose venv was installed from patch A's
/// vendored wheel (`poetry install` after the first vendor) still moves to
/// the superseding patch B: poetry.lock is rewired to B and A's artifact is
/// swept, instead of `pypi_poetry_source_already_exists` (exit 1).
#[tokio::test]
async fn poetry_revendors_to_a_superseding_patch_over_a_patched_venv() {
    let (_tmp, root) = project();
    let files = stage_poetry(&root);
    let original = std::fs::read_to_string(root.join("poetry.lock")).unwrap();
    vendor_project(&root, files);

    let venv = root.join("../patched-venv");
    venv_installed_from_patch_a(&venv);
    let extra = [("VIRTUAL_ENV", venv.to_str().unwrap())];
    stage_manifest_with(&root, UUID_B, PATCHED_B);
    let (code, env) = run_cli(&root, &["vendor"], &extra);
    assert_eq!(code, 0, "re-vendor to B: {env:#}");
    assert!(
        env.to_string().contains("vendor_stale_artifact_removed"),
        "A's artifact is swept: {env:#}"
    );
    let lock = std::fs::read_to_string(root.join("poetry.lock")).unwrap();
    assert!(
        lock.contains(&format!(".socket/vendor/pypi/{UUID_B}/")) && !lock.contains(UUID),
        "poetry.lock is rewired to B:\n{lock}"
    );
    assert!(!root.join(format!(".socket/vendor/pypi/{UUID}")).exists());

    let (code, env) = run_cli(&root, &["vendor", "--revert"], &extra);
    assert_eq!(code, 0, "revert B: {env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("poetry.lock")).unwrap(),
        original,
        "revert restores the registry lock"
    );
}

/// #1105: a project hosted at patch A whose venv was then synced from the
/// hosted lock (`uv sync`, `poetry install`, `uv pip install -r`), so six
/// holds A's patched bytes, while the agent manifest already names the
/// superseding patch B. Plain `vendor` used to drop the package as
/// `package_not_installed` (exit 1, the project left hosted on A). It now
/// ejects the hosted pin: A's record comes from the API, never the
/// manifest or the venv, and the project ends up vendored at A.
/// (`scan --mode vendored` is how to move to B; the superseded-install
/// rule it relies on is covered by `probe_miss_only_drops_a_record_with_siblings`.)
#[tokio::test]
async fn hosted_to_vendored_ejects_the_hosted_pin_over_a_hosted_venv() {
    let lanes: [(&str, StageFn); 3] = [
        ("uv", stage_uv_with_sibling),
        ("poetry", stage_poetry),
        ("requirements", stage_requirements),
    ];
    for (lane, stage) in lanes {
        let (_tmp, root) = project();
        let files = stage(&root);
        let server = MockServer::start().await;
        let hosted_url = mount_hosted_api(&server, true).await;
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "{lane}: hosted scan at A: {env:#}");
        assert!(
            files.iter().any(|f| std::fs::read_to_string(root.join(f))
                .unwrap()
                .contains(&hosted_url)),
            "{lane}: hosted mode pins A: {env:#}"
        );

        let venv = root.join("../hosted-venv");
        venv_installed_from_patch_a(&venv);
        // Serve A's prebuilt artifact and record, then point the manifest
        // at B: the eject must not read it.
        stage_manifest(&root);
        prebuilt_common::mount_project(&server, &root).await;
        mount_patch_view(&server).await;
        stage_manifest_with(&root, UUID_B, PATCHED_B);
        mount_pypi_json(&server).await;
        let uri = server.uri();
        let pypi = format!("{uri}/pypi");
        let extra = [
            ("VIRTUAL_ENV", venv.to_str().unwrap()),
            ("SOCKET_PYPI_JSON_API", pypi.as_str()),
        ];
        let mut args = vec!["vendor", "--patch-server-url", &uri, "--vendor-url", &uri];
        args.extend(api_args(&uri));

        let (code, env) = run_cli(&root, &args, &extra);
        assert_eq!(code, 0, "{lane}: eject of hosted A: {env:#}");
        assert!(
            !env.to_string().contains("package_not_installed"),
            "{lane}: the installed copy is not reported missing: {env:#}"
        );
        let wired: String = files
            .iter()
            .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
            .collect();
        assert!(
            wired.contains(&format!(".socket/vendor/pypi/{UUID}/"))
                && !wired.contains(&hosted_url)
                && !wired.contains(UUID_B),
            "{lane}: wired to vendored A, hosted A gone, manifest B unread:\n{wired}"
        );
    }
}

/// six's patch record as the service names it: a PyPI record's purl names
/// the artifact its patch was made from. A lock names the release, [`PURL`].
const QUALIFIED: &str = "pkg:pypi/six@1.16.0?artifact_id=py2-py3-none-any-whl";

/// Discovery answering patch `uuid` for six under the release's purl, and
/// the record of `uuid` under [`QUALIFIED`]. It outranks the discovery of
/// [`mount_hosted_api`] and the records of `prebuilt_common::mount_project`.
async fn mount_qualified_patch(server: &MockServer, uuid: &str, patched: &[u8]) {
    use base64::Engine as _;
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{ "purl": PURL, "patches": [{
                "uuid": uuid, "purl": PURL, "tier": "free", "cveIds": [], "ghsaIds": [],
                "severity": "high", "title": "pypi eject fixture"
            }]}],
            "canAccessPaidPatches": false,
        })))
        .with_priority(2)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "patches": [{
                "uuid": uuid, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .with_priority(2)
        .mount(server)
        .await;
    for view in [
        format!("/v0/orgs/{ORG}/patches/view/{uuid}"),
        format!("/patch/view/{uuid}"),
    ] {
        Mock::given(method("GET"))
            .and(path(view))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "uuid": uuid,
                "purl": QUALIFIED,
                "publishedAt": "2026-01-01T00:00:00Z",
                "files": { "six.py": {
                    "beforeHash": compute_git_sha256_from_bytes(ORIG),
                    "afterHash": compute_git_sha256_from_bytes(patched),
                    "blobContent": encode(patched),
                    "beforeBlobContent": encode(ORIG),
                }},
                "vulnerabilities": {},
                "description": "pypi eject fixture",
                "license": "MIT",
                "tier": "free"
            })))
            .with_priority(2)
            .mount(server)
            .await;
    }
}

/// Serve the prebuilt artifact of patch `uuid` (patched `six.py`:
/// `patched`) from `server`, leaving the project with no agent manifest:
/// a hosted or vendored project holds none.
async fn mount_prebuilt(server: &MockServer, root: &Path, uuid: &str, patched: &[u8]) {
    stage_manifest_with(root, uuid, patched);
    prebuilt_common::mount_project(server, root).await;
    std::fs::remove_file(root.join(".socket/manifest.json")).unwrap();
    std::fs::remove_dir_all(root.join(".socket/blobs")).unwrap();
    // A hosted project has no `.socket/` at all.
    let _ = std::fs::remove_dir(root.join(".socket"));
}

/// `(key, patch uuid)` of every vendor ledger entry, sorted.
fn vendor_ledger(root: &Path) -> Vec<(String, String)> {
    let Ok(bytes) = std::fs::read(root.join(".socket/vendor/state.json")) else {
        return Vec::new();
    };
    let state: Value = serde_json::from_slice(&bytes).unwrap();
    let mut entries: Vec<(String, String)> = state["entries"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, entry)| (key.clone(), entry["uuid"].as_str().unwrap().to_string()))
        .collect();
    entries.sort();
    entries
}

/// #2828: the eject filed six under the release's purl, as the lock names
/// it, and the next patch update filed it again under the purl the patch
/// record names ([`QUALIFIED`]), beside the first entry. `vendor --check`
/// failed from then on, over an entry nothing wires any more, and no
/// remedy it named changed that. The update replaces the eject's entry,
/// whether this release filed it or an earlier one did, and `rollback`
/// still restores the registry lock.
#[tokio::test]
async fn a_newer_patch_after_the_eject_replaces_the_ejects_entry() {
    let lanes: [(&str, StageFn); 3] = [
        ("uv", stage_uv_with_sibling),
        ("poetry", stage_poetry),
        ("requirements", stage_requirements),
    ];
    for (lane, stage) in lanes {
        for earlier in [true, false] {
            let tag = format!(
                "{lane}, ejected {}",
                if earlier {
                    "by an earlier release"
                } else {
                    "now"
                }
            );
            let (_tmp, root) = project();
            let files = stage(&root);
            let originals: Vec<Vec<u8>> = files
                .iter()
                .map(|f| std::fs::read(root.join(f)).unwrap())
                .collect();
            let venv = root.join("../hosted-venv");
            let venv_var = ("VIRTUAL_ENV", venv.to_str().unwrap());

            // Hosted at A, installed, then ejected.
            let server = MockServer::start().await;
            let uri = server.uri();
            mount_hosted_api(&server, true).await;
            let (code, env) = hosted_scan(&root, &server);
            assert_eq!(code, 0, "{tag}: hosted scan at A: {env:#}");
            venv_installed_from_patch_a(&venv);
            mount_prebuilt(&server, &root, UUID, PATCHED).await;
            mount_qualified_patch(&server, UUID, PATCHED).await;
            mount_pypi_json(&server).await;
            let pypi = format!("{uri}/pypi");
            let extra = [venv_var, ("SOCKET_PYPI_JSON_API", pypi.as_str())];
            let mut eject = vec!["vendor", "--yes", "--patch-server-url", &uri];
            eject.extend(["--vendor-url", &uri]);
            eject.extend(api_args(&uri));
            let (code, env) = run_cli(&root, &eject, &extra);
            assert_eq!(code, 0, "{tag}: the eject: {env:#}");
            if earlier {
                // The ledger as the eject wrote it before it filed a record
                // under the purl its patch names: under the lock's.
                let path = root.join(".socket/vendor/state.json");
                let mut state: Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                let entries = state["entries"].as_object_mut().unwrap();
                if let Some(entry) = entries.remove(QUALIFIED) {
                    entries.insert(PURL.to_string(), entry);
                }
                std::fs::write(&path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
            }
            let filed = if earlier { PURL } else { QUALIFIED };
            assert_eq!(
                vendor_ledger(&root),
                [(filed.to_string(), UUID.to_string())],
                "{tag}: the eject's entry"
            );

            // The service publishes B. Its prebuilt answers come from a
            // second server, which holds A's record too.
            let newer = MockServer::start().await;
            let uri = newer.uri();
            mount_prebuilt(&newer, &root, UUID_B, PATCHED_B).await;
            mount_qualified_patch(&newer, UUID_B, PATCHED_B).await;
            mount_qualified_patch(&newer, UUID, PATCHED).await;
            mount_pypi_json(&newer).await;
            let pypi = format!("{uri}/pypi");
            let extra = [venv_var, ("SOCKET_PYPI_JSON_API", pypi.as_str())];
            let service = [
                "--patch-server-url",
                uri.as_str(),
                "--vendor-url",
                uri.as_str(),
            ];
            let mut scan = vec!["scan", "--mode", "vendored", "--yes"];
            scan.extend(service);
            scan.extend(api_args(&uri));
            let (code, env) = run_cli(&root, &scan, &extra);
            assert_eq!(code, 0, "{tag}: scan --mode vendored at B: {env:#}");
            assert_eq!(
                vendor_ledger(&root),
                [(QUALIFIED.to_string(), UUID_B.to_string())],
                "{tag}: B's entry replaces the eject's"
            );
            let wired: String = files
                .iter()
                .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
                .collect();
            assert!(
                wired.contains(&format!(".socket/vendor/pypi/{UUID_B}/")) && !wired.contains(UUID),
                "{tag}: wired to B alone:\n{wired}"
            );
            assert!(
                !root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
                "{tag}: A's copy is swept"
            );
            let mut check = vec!["vendor", "--check"];
            check.extend(service);
            check.extend(api_args(&uri));
            let (code, env) = run_cli(&root, &check, &extra);
            assert_eq!(code, 0, "{tag}: vendor --check: {env:#}");

            let mut rollback = vec!["rollback", "--yes"];
            rollback.extend(service);
            rollback.extend(api_args(&uri));
            let (code, env) = run_cli(&root, &rollback, &extra);
            assert_eq!(code, 0, "{tag}: rollback: {env:#}");
            for (file, original) in files.iter().zip(&originals) {
                assert_eq!(
                    std::fs::read(root.join(file)).unwrap(),
                    *original,
                    "{tag}: rollback restores {file} byte for byte"
                );
            }
        }
    }
}

const UV_LOCK: &str = r#"version = 1
revision = 2
requires-python = ">=3.9"

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.metadata]
requires-dist = [{ name = "six", specifier = "==1.16.0" }]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz", hash = "sha256:SDIST_SHA", size = 34041, upload-time = "2021-05-05T14:18:18.379Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl", hash = "sha256:WHEEL_SHA", size = 11053, upload-time = "2021-05-05T14:18:17.237Z" },
]
"#;

/// A uv project; returns its wiring files.
fn stage_uv(root: &Path) -> &'static [&'static str] {
    std::fs::write(
        root.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\"]\n",
    )
    .unwrap();
    std::fs::write(
        root.join("uv.lock"),
        UV_LOCK
            .replace("WHEEL_SHA", WHEEL_SHA)
            .replace("SDIST_SHA", SDIST_SHA),
    )
    .unwrap();
    &["uv.lock", "pyproject.toml"]
}

#[tokio::test]
async fn uv_vendored_to_hosted() {
    let (_tmp, root) = project();
    let files = stage_uv(&root);
    assert_vendored_to_hosted(&root, files).await;
}

/// #564: under `no-sources = true` (pyproject's `[tool.uv]` or a project
/// `uv.toml`) uv ignores `[tool.uv.sources]`, so a wired source fails
/// `uv sync --locked` and a plain `uv sync` installs the unpatched wheel.
/// Both modes used to wire it and exit 0; they must refuse and write
/// nothing.
#[tokio::test]
async fn uv_no_sources_is_refused_in_both_modes() {
    for (file, setting) in [
        ("pyproject.toml", "\n[tool.uv]\nno-sources = true\n"),
        ("uv.toml", "no-sources = true\n"),
    ] {
        let (_tmp, root) = project();
        stage_uv(&root);
        let path = root.join(file);
        let mut text = std::fs::read_to_string(&path).unwrap_or_default();
        text.push_str(setting);
        std::fs::write(&path, text).unwrap();
        let before = tree(&root);

        let server = MockServer::start().await;
        mount_hosted_api(&server, true).await;
        let (code, env) = hosted_scan(&root, &server);
        // Skipped with the refusal as its warning, like the other uv
        // project shapes hosted mode cannot wire.
        assert_eq!(code, 0, "hosted {file}: {env:#}");
        assert_eq!(hosted_pinned(&env), 0, "hosted {file}: {env:#}");
        assert!(
            env.to_string().contains("redirect_uv_project_unsupported")
                && env.to_string().contains("no-sources"),
            "hosted {file}: {env:#}"
        );
        assert_eq!(tree(&root), before, "hosted {file} wrote nothing");

        stage_manifest(&root);
        let before = tree(&root);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_ne!(code, 0, "vendored {file}: {env:#}");
        assert!(
            env.to_string().contains("pypi_uv_no_sources"),
            "vendored {file}: {env:#}"
        );
        assert_eq!(tree(&root), before, "vendored {file} wrote nothing");
    }
}

/// #1603: under `no-binary = true` or a `no-binary-package` list naming the
/// package (pyproject's `[tool.uv]`, a project `uv.toml`, or a PEP 723
/// script's own `[tool.uv]`), uv installs the package only from an sdist,
/// so the patched wheel both modes wire fails every `uv sync`. Both used to
/// wire it and exit 0; they must refuse and write nothing. `no-build-package`
/// allows wheels, so it is still wired.
#[tokio::test]
async fn uv_no_binary_is_refused_in_both_modes() {
    for (script, file, setting, refused) in [
        (
            false,
            "pyproject.toml",
            "\n[tool.uv]\nno-binary-package = [\"Six\"]\n",
            true,
        ),
        (
            false,
            "pyproject.toml",
            "\n[tool.uv]\nno-binary = true\n",
            true,
        ),
        (false, "uv.toml", "no-binary-package = [\"six\"]\n", true),
        (true, "job.py", "", true),
        (
            false,
            "pyproject.toml",
            "\n[tool.uv]\nno-build-package = [\"six\"]\n",
            false,
        ),
    ] {
        let (_tmp, root) = project();
        let label = if script { "script" } else { file };
        if script {
            stage_script_lock(&root);
            let path = root.join(file);
            let text = std::fs::read_to_string(&path).unwrap().replace(
                "# ///\n",
                "#\n# [tool.uv]\n# no-binary-package = [\"six\"]\n# ///\n",
            );
            assert!(text.contains("no-binary-package"), "{text}");
            std::fs::write(&path, text).unwrap();
        } else {
            stage_uv(&root);
            let path = root.join(file);
            let mut text = std::fs::read_to_string(&path).unwrap_or_default();
            text.push_str(setting);
            std::fs::write(&path, text).unwrap();
        }
        let before = tree(&root);

        let server = MockServer::start().await;
        mount_hosted_api(&server, true).await;
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "hosted {label}: {env:#}");
        if !refused {
            assert_eq!(hosted_pinned(&env), 1, "hosted {label}: {env:#}");
            let (_tmp, root) = project();
            stage_uv(&root);
            let path = root.join(file);
            let mut text = std::fs::read_to_string(&path).unwrap_or_default();
            text.push_str(setting);
            std::fs::write(&path, text).unwrap();
            stage_manifest(&root);
            let (code, env) = run_cli(&root, &["vendor"], &[]);
            assert_eq!(code, 0, "vendored {label}: {env:#}");
            assert!(
                !env.to_string().contains("pypi_uv_no_binary"),
                "vendored {label}: {env:#}"
            );
            continue;
        }
        assert_eq!(hosted_pinned(&env), 0, "hosted {label}: {env:#}");
        let unsupported = if script {
            "redirect_uv_script_unsupported"
        } else {
            "redirect_uv_project_unsupported"
        };
        assert!(
            env.to_string().contains(unsupported) && env.to_string().contains("no-binary"),
            "hosted {label}: {env:#}"
        );
        assert_eq!(tree(&root), before, "hosted {label} wrote nothing");

        stage_manifest(&root);
        let before = tree(&root);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_ne!(code, 0, "vendored {label}: {env:#}");
        assert!(
            env.to_string().contains("pypi_uv_no_binary"),
            "vendored {label}: {env:#}"
        );
        assert_eq!(tree(&root), before, "vendored {label} wrote nothing");
    }
}

/// #1603: `uv pip compile --no-binary six --format pylock.toml` records six
/// with only its sdist, and `uv pip` installs six only from an sdist under
/// that flag or a uv `no-binary` setting covering it, so the patched wheel
/// both modes wire fails the matching `uv pip sync`. Both used to wire it
/// and exit 0; they must refuse and write nothing. A flag naming another
/// package leaves the wheel installable.
#[tokio::test]
async fn uv_pylock_no_binary_is_refused_in_both_modes() {
    let pylock = |flags: &str| {
        format!(
            "# This file was autogenerated by uv via the following command:\n\
             #    uv pip compile req.in{flags} --format pylock.toml -o pylock.toml\n\
             lock-version = \"1.0\"\ncreated-by = \"uv\"\nrequires-python = \">=3.9\"\n\n\
             [[packages]]\nname = \"six\"\nversion = \"1.16.0\"\n\
             sdist = {{ url = \"https://files.pythonhosted.org/six-1.16.0.tar.gz\", \
             hashes = {{ sha256 = \"{SDIST_SHA}\" }} }}\n\
             wheels = [{{ url = \"https://files.pythonhosted.org/{WHEEL}\", \
             hashes = {{ sha256 = \"{WHEEL_SHA}\" }} }}]\n"
        )
    };
    let sdist_only = |flags: &str| {
        let lock = pylock(flags);
        let wheels = lock.find("wheels = ").unwrap();
        lock[..wheels].to_string()
    };
    for (lock, config, refused) in [
        (sdist_only(" --no-binary six"), None, true),
        (sdist_only(" --no-binary :all:"), None, true),
        (
            pylock(""),
            Some(("uv.toml", "[pip]\nno-binary = [\"six\"]\n")),
            true,
        ),
        (pylock(" --no-binary idna"), None, false),
    ] {
        let label = format!("{config:?} {}", lock.lines().nth(1).unwrap());
        let stage = |root: &Path| {
            std::fs::write(root.join("pylock.toml"), &lock).unwrap();
            if let Some((file, text)) = config {
                std::fs::write(root.join(file), text).unwrap();
            }
        };
        let (_tmp, root) = project();
        stage(&root);
        let before = tree(&root);
        let server = MockServer::start().await;
        mount_hosted_api(&server, true).await;
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "hosted {label}: {env:#}");
        if refused {
            assert_eq!(hosted_pinned(&env), 0, "hosted {label}: {env:#}");
            assert!(
                env.to_string().contains("redirect_uv_lock_unsupported")
                    && env.to_string().contains("only from an sdist"),
                "hosted {label}: {env:#}"
            );
            assert_eq!(tree(&root), before, "hosted {label} wrote nothing");
        } else {
            assert_eq!(hosted_pinned(&env), 1, "hosted {label}: {env:#}");
        }

        let (_tmp, root) = project();
        stage(&root);
        stage_manifest(&root);
        let before = tree(&root);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        if refused {
            assert_ne!(code, 0, "vendored {label}: {env:#}");
            assert!(
                env.to_string().contains("pypi_uv_no_binary"),
                "vendored {label}: {env:#}"
            );
            assert_eq!(tree(&root), before, "vendored {label} wrote nothing");
        } else {
            assert_eq!(code, 0, "vendored {label}: {env:#}");
        }
    }
}

/// #1603: in a uv workspace member, `uv pip` reads the workspace root's
/// settings and never the member's own `[tool.uv]`, so a workspace-level
/// `no-binary-package` naming six makes the member's `uv pip sync` refuse
/// the patched wheel even though the member's pyproject (here holding only
/// `[tool.uv.sources]`) sets nothing. A run in a governed member is refused
/// whole in both modes (#1138) before any lock is read, so its pylock is
/// never wired.
#[tokio::test]
async fn uv_pylock_in_a_workspace_member_is_not_wired() {
    let lock = format!(
        "# This file was autogenerated by uv via the following command:\n\
         #    uv pip compile req.in --format pylock.toml -o pylock.toml\n\
         lock-version = \"1.0\"\ncreated-by = \"uv\"\nrequires-python = \">=3.9\"\n\n\
         [[packages]]\nname = \"six\"\nversion = \"1.16.0\"\n\
         sdist = {{ url = \"https://files.pythonhosted.org/six-1.16.0.tar.gz\", \
         hashes = {{ sha256 = \"{SDIST_SHA}\" }} }}\n\
         wheels = [{{ url = \"https://files.pythonhosted.org/{WHEEL}\", \
         hashes = {{ sha256 = \"{WHEEL_SHA}\" }} }}]\n"
    );
    let stage = |root: &Path| {
        std::fs::write(
            root.parent().unwrap().join("pyproject.toml"),
            "[tool.uv.workspace]\nmembers = [\"proj\"]\n[tool.uv]\nno-binary-package = [\"six\"]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("pyproject.toml"),
            "[project]\nname = \"proj\"\nversion = \"0\"\n[tool.uv.sources]\nlib = { workspace = true }\n",
        )
        .unwrap();
        std::fs::write(root.join("pylock.toml"), &lock).unwrap();
    };

    let (_tmp, root) = project();
    stage(&root);
    let before = tree(&root);
    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let (code, env) = hosted_scan(&root, &server);
    assert_ne!(code, 0, "hosted: {env:#}");
    assert!(
        env.to_string()
            .contains("redirect_workspace_lockfile_elsewhere"),
        "hosted: {env:#}"
    );
    assert_eq!(tree(&root), before, "hosted wrote nothing");

    let (_tmp, root) = project();
    stage(&root);
    stage_manifest(&root);
    let before = tree(&root);
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_ne!(code, 0, "vendored: {env:#}");
    assert!(
        env.to_string().contains("pypi_uv_workspace_unsupported"),
        "vendored: {env:#}"
    );
    assert_eq!(tree(&root), before, "vendored wrote nothing");
}

/// #1501: a PEP 723 script takes uv's settings from the nearest directory
/// at or above it that holds a `uv.toml` or a `pyproject.toml` with
/// `[tool.uv]`. A parent project's `no-sources = true` therefore drops the
/// script's source too, so both modes must refuse a script scanned from a
/// subdirectory just as they do beside the setting. A parent pyproject
/// without `[tool.uv]` sets nothing, and the script is still wired.
#[tokio::test]
async fn uv_script_no_sources_in_a_parent_is_refused_in_both_modes() {
    let parent_pyproject = "[project]\nname = \"root\"\nversion = \"0.1.0\"\n";
    for (file, setting, refused) in [
        ("uv.toml", "no-sources = true\n".to_string(), true),
        (
            "pyproject.toml",
            format!("{parent_pyproject}\n[tool.uv]\nno-sources = true\n"),
            true,
        ),
        (
            "pyproject.toml",
            format!("{parent_pyproject}\n[tool.uv]\nno-sources-package = [\"Six\"]\n"),
            true,
        ),
        ("pyproject.toml", parent_pyproject.to_string(), false),
    ] {
        let (_tmp, root) = project();
        stage_script_lock(&root);
        std::fs::write(root.parent().unwrap().join(file), &setting).unwrap();
        let before = tree(&root);

        let server = MockServer::start().await;
        mount_hosted_api(&server, true).await;
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "hosted {file}: {env:#}");
        if refused {
            assert_eq!(hosted_pinned(&env), 0, "hosted {file}: {env:#}");
            assert!(
                env.to_string().contains("redirect_uv_script_unsupported")
                    && env.to_string().contains(&format!("../{file}")),
                "hosted {file}: {env:#}"
            );
            assert_eq!(tree(&root), before, "hosted {file} wrote nothing");
        } else {
            assert_eq!(hosted_pinned(&env), 1, "hosted {file}: {env:#}");
            continue;
        }

        stage_manifest(&root);
        let before = tree(&root);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_ne!(code, 0, "vendored {file}: {env:#}");
        assert!(
            env.to_string().contains("pypi_uv_no_sources")
                && env.to_string().contains(&format!("../{file}")),
            "vendored {file}: {env:#}"
        );
        assert_eq!(tree(&root), before, "vendored {file} wrote nothing");
    }
}

/// #1545: a uv project whose own pyproject has no `[tool.uv]` (and no
/// `uv.toml` beside it) takes uv's settings from a parent `uv.toml` or
/// `[tool.uv]`. The `[tool.uv]` table a wired source adds would shadow
/// that parent, dropping its `resolution` / `exclude-newer`, so the
/// lock written with them fails `uv sync --locked`. Both modes used to
/// wire it and exit 0; they must refuse naming the parent and write
/// nothing. A parent holding only a workspace root's own metadata sets
/// nothing the project inherits, and the project is still wired.
#[tokio::test]
async fn uv_project_under_parent_settings_is_refused_in_both_modes() {
    let parent_pyproject = "[project]\nname = \"mono\"\nversion = \"0.1.0\"\n";
    for (file, setting, refused) in [
        (
            "uv.toml",
            "resolution = \"lowest-direct\"\n".to_string(),
            true,
        ),
        (
            "pyproject.toml",
            format!("{parent_pyproject}\n[tool.uv]\nexclude-newer = \"2024-01-01T00:00:00Z\"\n"),
            true,
        ),
        (
            "pyproject.toml",
            format!("{parent_pyproject}\n[tool.uv.workspace]\nmembers = []\n"),
            false,
        ),
    ] {
        let (_tmp, root) = project();
        stage_uv(&root);
        std::fs::write(root.parent().unwrap().join(file), &setting).unwrap();
        let before = tree(&root);

        let server = MockServer::start().await;
        mount_hosted_api(&server, true).await;
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "hosted {file}: {env:#}");
        if refused {
            assert_eq!(hosted_pinned(&env), 0, "hosted {file}: {env:#}");
            assert!(
                env.to_string().contains("redirect_uv_project_unsupported")
                    && env.to_string().contains(&format!("../{file}")),
                "hosted {file}: {env:#}"
            );
            assert_eq!(tree(&root), before, "hosted {file} wrote nothing");
        } else {
            assert_eq!(hosted_pinned(&env), 1, "hosted {file}: {env:#}");
            // Vendored: a fresh project, so hosted's wiring is not taken over.
            let (_tmp, root) = project();
            stage_uv(&root);
            std::fs::write(root.parent().unwrap().join(file), &setting).unwrap();
            stage_manifest(&root);
            let (code, env) = run_cli(&root, &["vendor"], &[]);
            assert_eq!(code, 0, "vendored {file}: {env:#}");
            assert!(
                !env.to_string().contains("pypi_uv_ancestor_settings"),
                "vendored {file}: {env:#}"
            );
            continue;
        }

        stage_manifest(&root);
        let before = tree(&root);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_ne!(code, 0, "vendored {file}: {env:#}");
        assert!(
            env.to_string().contains("pypi_uv_ancestor_settings")
                && env.to_string().contains(&format!("../{file}")),
            "vendored {file}: {env:#}"
        );
        assert_eq!(tree(&root), before, "vendored {file} wrote nothing");
    }
}

/// In a uv workspace, uv takes a member's script settings from the
/// workspace root, so a member's own `[tool.uv]` does not shield the script
/// from the root's `no-sources`. The #1138 workspace-member guard refuses
/// the run before the script lane's own lookup, in both modes.
#[tokio::test]
async fn uv_script_in_a_workspace_member_is_not_wired() {
    let (_tmp, root) = project();
    stage_script_lock(&root);
    std::fs::write(
        root.join("pyproject.toml"),
        "[project]\nname = \"s\"\nversion = \"0.1.0\"\n\n[tool.uv]\npackage = false\n",
    )
    .unwrap();
    std::fs::write(
        root.parent().unwrap().join("pyproject.toml"),
        "[project]\nname = \"b\"\nversion = \"0.1.0\"\n\n[tool.uv.workspace]\nmembers = [\"proj\"]\n\n[tool.uv]\nno-sources = true\n",
    )
    .unwrap();
    let before = tree(&root);

    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(code, 1, "hosted: {env:#}");
    assert_eq!(
        env["error"]["code"], "redirect_workspace_lockfile_elsewhere",
        "hosted: {env:#}"
    );
    assert_eq!(tree(&root), before, "hosted wrote nothing");

    stage_manifest(&root);
    let before = tree(&root);
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_ne!(code, 0, "vendored: {env:#}");
    assert!(
        env.to_string().contains("pypi_uv_workspace_unsupported"),
        "vendored: {env:#}"
    );
    assert_eq!(tree(&root), before, "vendored wrote nothing");
}

/// A Hatch project; returns its wiring files.
fn stage_hatch(root: &Path) -> &'static [&'static str] {
    std::fs::write(
        root.join("pyproject.toml"),
        "[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n\n[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\"]\n",
    )
    .unwrap();
    &["pyproject.toml"]
}

#[tokio::test]
async fn hatch_vendored_to_hosted() {
    let (_tmp, root) = project();
    let files = stage_hatch(&root);
    assert_vendored_to_hosted(&root, files).await;
}

/// Stages one flavor's project files; returns its wiring files.
type StageFn = fn(&Path) -> &'static [&'static str];

/// A uv PEP 723 script with its `.py.lock`; returns its wiring files.
fn stage_script_lock(root: &Path) -> &'static [&'static str] {
    std::fs::write(
        root.join("job.py"),
        "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"six==1.16.0\"]\n# ///\nimport six\n",
    )
    .unwrap();
    std::fs::write(
        root.join("job.py.lock"),
        format!(
            "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\nrequirements = [{{name = \"six\", specifier = \"==1.16.0\"}}]\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = {{registry = \"https://pypi.org/simple\"}}\nwheels = [{{url = \"https://files.pythonhosted.org/six-1.16.0-py2.py3-none-any.whl\", hash = \"sha256:{WHEEL_SHA}\"}}]\n"
        ),
    )
    .unwrap();
    &["job.py", "job.py.lock"]
}

/// The script lock staged by [`stage_script_lock`] after `uv remove --script
/// job.py six`: uv drops the dependency, its `[tool.uv.sources]` line and
/// the lock package, so neither file names the vendored uuid any more.
fn uv_remove_script_six(root: &Path) {
    std::fs::write(
        root.join("job.py"),
        "# /// script\n# requires-python = \">=3.9\"\n# dependencies = []\n# ///\nimport six\n",
    )
    .unwrap();
    std::fs::write(
        root.join("job.py.lock"),
        "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n",
    )
    .unwrap();
}

/// #1214: after `uv remove --script` drops a vendored package from a PEP 723
/// script and its lock, every unwind must retire the entry: the wheel and
/// the ledger entry go and `vendor --check` turns green. Before the fix each
/// one kept the entry as `vendor_lock_entry_drifted` (nothing to undo), so
/// `vendor --check` stayed red and its own `scan --prune` remedy looped.
#[tokio::test]
async fn script_lock_unwinds_after_uv_remove_script() {
    assert_script_lock_unwinds(stage_script_lock, uv_remove_script_six).await;
}

/// A PEP 723 script whose six arrives only TRANSITIVELY (through
/// python-dateutil), with its `.py.lock`; returns its wiring files.
fn stage_transitive_script_lock(root: &Path) -> &'static [&'static str] {
    std::fs::write(
        root.join("job.py"),
        "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"python-dateutil==2.8.2\"]\n# ///\nimport six\n",
    )
    .unwrap();
    std::fs::write(
        root.join("job.py.lock"),
        format!(
            "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\nrequirements = [{{ name = \"python-dateutil\", specifier = \"==2.8.2\" }}]\n\n[[package]]\nname = \"python-dateutil\"\nversion = \"2.8.2\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\ndependencies = [{{ name = \"six\" }}]\nwheels = [{{ url = \"https://files.pythonhosted.org/python_dateutil-2.8.2-py2.py3-none-any.whl\", hash = \"sha256:{}\" }}]\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\nwheels = [{{ url = \"https://files.pythonhosted.org/six-1.16.0-py2.py3-none-any.whl\", hash = \"sha256:{WHEEL_SHA}\" }}]\n",
            "d".repeat(64)
        ),
    )
    .unwrap();
    &["job.py", "job.py.lock"]
}

/// What `uv remove --script job.py python-dateutil` leaves of the vendored
/// [`stage_transitive_script_lock`] (checked against uv 0.11.19): the
/// dependency and both lock units go, while the script's `[tool.uv]`
/// override + source and the lock's `[manifest] overrides` socket-patch
/// wrote stay, still naming the vendored wheel.
fn uv_remove_script_parent(root: &Path) {
    let script = std::fs::read_to_string(root.join("job.py")).unwrap();
    std::fs::write(
        root.join("job.py"),
        script.replace("\"python-dateutil==2.8.2\"", ""),
    )
    .unwrap();
    let lock = std::fs::read_to_string(root.join("job.py.lock")).unwrap();
    let overrides = lock
        .lines()
        .find(|line| line.starts_with("overrides = "))
        .expect("the vendored lock carries the override");
    std::fs::write(
        root.join("job.py.lock"),
        format!(
            "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\n{overrides}\n"
        ),
    )
    .unwrap();
}

/// #1287: the script lane of a vendored TRANSITIVE package whose parent
/// `uv remove --script` dropped: every unwind retires the entry instead of
/// drift-keeping it, and `vendor --check` turns green.
#[tokio::test]
async fn transitive_script_lock_unwinds_after_uv_remove_of_its_parent() {
    assert_script_lock_unwinds(stage_transitive_script_lock, uv_remove_script_parent).await;
}

/// Vendor the script lock `stage` writes, apply `remove` (a `uv remove
/// --script`), then every unwind must retire the entry (see
/// [`script_lock_unwinds_after_uv_remove_script`]). Files the unwind
/// restores must no longer name the vendored wheel.
async fn assert_script_lock_unwinds(stage: StageFn, remove: fn(&Path)) {
    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let uri = server.uri();
    let prune = vec![
        "scan",
        "--mode",
        "vendored",
        "--prune",
        "--yes",
        "--api-url",
        &uri,
        "--org",
        ORG,
        "--api-token",
        "fake-token",
    ];
    for unwind in [
        vec!["vendor", "--revert"],
        prune.clone(),
        vec!["remove", PURL, "--yes", "--offline"],
        vec!["rollback", "--yes", "--offline"],
        hosted_scan_args(&uri),
    ] {
        let (_tmp, root) = project();
        let files = stage(&root);
        vendor_project(&root, files);
        remove(&root);
        let removed: Vec<String> = files
            .iter()
            .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
            .collect();
        // What remains after the unwind: the user's own content, with any
        // surviving socket-patch wiring gone.
        let transitive = removed.iter().any(|text| text.contains(UUID));
        let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
        assert_eq!(code, 1, "{unwind:?}: the removal is flagged first: {env:#}");

        let (code, env) = run_cli(&root, &unwind, &[]);
        assert_eq!(code, 0, "{unwind:?}: {env:#}");
        let env = if unwind.contains(&"hosted") {
            // A hosted scan never reverts vendored entries; it names the
            // vendored prune as the fix, which must now converge.
            assert!(
                env.to_string().contains("vendor_ledger_entry_unwired"),
                "{unwind:?}: {env:#}"
            );
            let (code, env) = run_cli(&root, &prune, &[]);
            assert_eq!(code, 0, "{unwind:?} then prune: {env:#}");
            env
        } else {
            env
        };
        let rendered = env.to_string();
        assert!(
            !rendered.contains("vendor_lock_entry_drifted")
                && !rendered.contains("vendor_artifact_kept"),
            "{unwind:?}: a removed dependency is not drift: {env:#}"
        );
        assert!(
            !root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
            "{unwind:?}: the vendored wheel is reclaimed"
        );
        let ledger =
            std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap_or_default();
        assert!(!ledger.contains(UUID), "{unwind:?}: {ledger}");
        for (f, text) in files.iter().zip(&removed) {
            let after = std::fs::read_to_string(root.join(f)).unwrap();
            if transitive {
                assert!(
                    !after.contains(UUID) && !after.contains("override"),
                    "{unwind:?}: {f} is unwired:\n{after}"
                );
            } else {
                assert_eq!(&after, text, "{unwind:?}: {f} stays as uv left it");
            }
        }
        // `vendor --revert` and `rollback` keep the manifest record, so
        // check then reports the patch as not vendored; the unwinds that
        // retire the record leave check green.
        if matches!(unwind[0], "scan" | "remove") {
            let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
            assert_eq!(code, 0, "{unwind:?}: check is green afterwards: {env:#}");
        }
    }
}

/// Two uv PEP 723 scripts, `a.py` and `b.py`, each with its `.py.lock`,
/// vendored into one ledger entry; returns its wiring files.
fn stage_two_script_locks(root: &Path) -> &'static [&'static str] {
    stage_script_lock(root);
    for file in ["job.py", "job.py.lock"] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        std::fs::remove_file(root.join(file)).unwrap();
        for script in ["a", "b"] {
            std::fs::write(root.join(file.replacen("job", script, 1)), &text).unwrap();
        }
    }
    &["a.py", "a.py.lock", "b.py", "b.py.lock"]
}

/// Two PEP 751 locks, `pylock.toml` and `pylock.dev.toml`, both locking
/// six; returns its wiring files.
fn stage_two_pylocks(root: &Path) -> &'static [&'static str] {
    let lock = format!(
        "lock-version = \"1.0\"\ncreated-by = \"uv\"\nrequires-python = \">=3.9\"\n\n[[packages]]\nname = \"six\"\nversion = \"1.16.0\"\nindex = \"https://pypi.org/simple\"\nwheels = [{{ url = \"https://files.pythonhosted.org/six-1.16.0-py2.py3-none-any.whl\", hashes = {{ sha256 = \"{WHEEL_SHA}\" }} }}]\n"
    );
    for file in ["pylock.toml", "pylock.dev.toml"] {
        std::fs::write(root.join(file), &lock).unwrap();
    }
    &["pylock.toml", "pylock.dev.toml"]
}

/// `uv remove --script b.py six` on [`stage_two_script_locks`].
fn uv_remove_six_from_b(root: &Path) {
    std::fs::write(
        root.join("b.py"),
        "# /// script\n# requires-python = \">=3.9\"\n# dependencies = []\n# ///\nimport six\n",
    )
    .unwrap();
    std::fs::write(
        root.join("b.py.lock"),
        "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n",
    )
    .unwrap();
}

/// #1285 / #890: one vendored entry wires several scripts (or PEP 751
/// locks), and the user changes just one of them: `uv remove --script
/// b.py six` (#1285), or deletes `b.py` and/or `b.py.lock`, or
/// `pylock.dev.toml` (#890). Every unwind must still restore the files the
/// user left alone and retire the entry. Before the fix #1285's shape was
/// drift-kept as a whole (`vendor_lock_entry_drifted`, a.py stayed wired;
/// `remove` / `rollback` exit 1) and #890's failed every unwind with
/// "cannot read ./b.py.lock".
#[tokio::test]
async fn multi_script_unwinds_after_one_script_changes() {
    type Change = (&'static str, StageFn, fn(&Path), &'static [&'static str]);
    let changes: [Change; 5] = [
        (
            "uv remove b",
            stage_two_script_locks,
            uv_remove_six_from_b,
            &[],
        ),
        (
            "rm b.py b.py.lock",
            stage_two_script_locks,
            |root| {
                std::fs::remove_file(root.join("b.py")).unwrap();
                std::fs::remove_file(root.join("b.py.lock")).unwrap();
            },
            &["b.py", "b.py.lock"],
        ),
        (
            "rm b.py.lock",
            stage_two_script_locks,
            |root| std::fs::remove_file(root.join("b.py.lock")).unwrap(),
            &["b.py.lock"],
        ),
        (
            "rm b.py",
            stage_two_script_locks,
            |root| std::fs::remove_file(root.join("b.py")).unwrap(),
            &["b.py"],
        ),
        (
            "rm pylock.dev.toml",
            stage_two_pylocks,
            |root| std::fs::remove_file(root.join("pylock.dev.toml")).unwrap(),
            &["pylock.dev.toml"],
        ),
    ];
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let uri = server.uri();
    for (label, stage, change, deleted) in changes {
        for unwind in [
            vec!["vendor", "--revert"],
            vec!["remove", PURL, "--yes", "--offline"],
            vec!["rollback", "--yes", "--offline"],
            hosted_scan_args(&uri),
        ] {
            let (_tmp, root) = project();
            let files = stage(&root);
            let originals: Vec<String> = files
                .iter()
                .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
                .collect();
            vendor_project(&root, files);
            change(&root);
            let changed: Vec<Option<String>> = files
                .iter()
                .map(|f| std::fs::read_to_string(root.join(f)).ok())
                .collect();

            let (code, env) = run_cli(&root, &unwind, &[]);
            assert_eq!(code, 0, "{label} / {unwind:?}: {env:#}");
            let rendered = env.to_string();
            let hosted = unwind.contains(&"hosted");
            if hosted && deleted == ["b.py"] {
                // Hosted mode refuses an orphan `.py.lock` whatever the
                // vendored state, so the takeover keeps the project vendored
                // (untouched) and names the hosted refusal, not a revert
                // failure.
                assert!(
                    rendered.contains("redirect_uv_script_missing")
                        && rendered.contains("redirect_takeover_kept_vendored")
                        && !rendered.contains("redirect_vendored_revert_failed"),
                    "{label} / {unwind:?}: {env:#}"
                );
                continue;
            }
            assert!(
                !rendered.contains("vendor_lock_entry_drifted")
                    && !rendered.contains("vendor_artifact_kept")
                    && !rendered.contains("cannot read"),
                "{label} / {unwind:?}: {env:#}"
            );
            for file in deleted {
                assert!(
                    rendered.contains(&format!("{file} no longer exists")),
                    "{label} / {unwind:?}: the missing {file} is named: {env:#}"
                );
            }
            if hosted {
                assert!(
                    rendered.contains("redirect_takeover_reverted_vendored"),
                    "{label} / {unwind:?}: {env:#}"
                );
            }
            assert!(
                !root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
                "{label} / {unwind:?}: the vendored wheel is reclaimed"
            );
            for ((f, original), changed) in files.iter().zip(&originals).zip(&changed) {
                let after = std::fs::read_to_string(root.join(f)).ok();
                let Some(after) = after else {
                    assert!(changed.is_none(), "{label} / {unwind:?}: {f} is gone");
                    continue;
                };
                assert!(
                    !after.contains(".socket/vendor/"),
                    "{label} / {unwind:?}: {f} is unwired:\n{after}"
                );
                let untouched = changed.as_deref().is_some_and(|c| c.contains(UUID));
                if hosted && untouched && after.contains(&hosted_url) {
                    // The takeover re-pins what it restored, hosted.
                    continue;
                }
                let expected = if untouched {
                    original.as_str()
                } else {
                    changed.as_deref().unwrap()
                };
                assert_eq!(after, expected, "{label} / {unwind:?}: {f}");
            }
        }
    }
}

/// A vendored PEP 723 script the user renamed (`git mv job.py tool.py`)
/// still installs from the vendored wheel through its own
/// `[tool.uv.sources]`. The revert skips the missing `job.py` record
/// (`vendor_lockfile_missing`, #890), but must keep the wheel `tool.py`
/// still names instead of deleting it out from under `uv run tool.py`.
#[tokio::test]
async fn renamed_vendored_script_keeps_its_wheel() {
    for unwind in [
        vec!["vendor", "--revert"],
        vec!["remove", PURL, "--yes", "--offline"],
        vec!["rollback", "--yes", "--offline"],
    ] {
        let (_tmp, root) = project();
        let files = stage_script_lock(&root);
        vendor_project(&root, files);
        std::fs::rename(root.join("job.py"), root.join("tool.py")).unwrap();
        let renamed = std::fs::read_to_string(root.join("tool.py")).unwrap();
        assert!(renamed.contains(UUID), "{renamed}");

        let (_, env) = run_cli(&root, &unwind, &[]);
        let rendered = env.to_string();
        assert!(
            rendered.contains("tool.py still resolves through it"),
            "{unwind:?}: the renamed script is named: {env:#}"
        );
        assert!(
            root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
            "{unwind:?}: the wheel tool.py installs from is kept"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("tool.py")).unwrap(),
            renamed,
            "{unwind:?}: the user's script is left alone"
        );
    }
}

/// #742 / #650 / #1136: a vendored uv project, uv script lock, Hatch
/// project and Poetry project (LF and CRLF) pick up a superseding patch. The manifest moves `six` from patch A to patch B
/// (different patched bytes); the next `vendor` must wire B's wheel, remove
/// A's uuid dir (`vendor_stale_artifact_removed`) and exit 0. Before the fix
/// it failed `pypi_uv_source_already_exists`,
/// `pypi_lock_source_already_exists`, `pypi_hatch_unsupported` or
/// `pypi_poetry_source_already_exists` (exit 1)
/// and the project kept installing patch A. `vendor --revert` afterwards
/// restores the user's original files byte for byte.
#[tokio::test]
async fn pyproject_flavors_vendored_revendor_superseding_patch() {
    const UUID_B: &str = "5c3e1a2b-7d4f-4e6a-9b8c-1d2e3f4a5b6d";
    const PATCHED_B: &[u8] = b"# six\nVERSION = '1.16.0'\nSOCKET_PATCHED = 2\n";
    let stages: [(&str, StageFn); 5] = [
        ("uv", stage_uv),
        ("script lock", stage_script_lock),
        ("hatch", stage_hatch),
        ("poetry", stage_poetry),
        ("poetry crlf", stage_poetry_crlf),
    ];
    for (flavor, stage) in stages {
        let (_tmp, root) = project();
        let files = stage(&root);
        let originals: Vec<String> = files
            .iter()
            .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
            .collect();
        vendor_project(&root, files);

        stage_manifest_with(&root, UUID_B, PATCHED_B);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(
            code, 0,
            "{flavor}: re-vendor to the superseding patch: {env:#}"
        );
        let rendered = env.to_string();
        assert!(!rendered.contains("already_exists"), "{flavor}: {env:#}");
        assert!(
            rendered.contains("vendor_stale_artifact_removed"),
            "{flavor}: patch A's artifact is reclaimed: {env:#}"
        );
        let wired_b: Vec<String> = files
            .iter()
            .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
            .collect();
        for (f, text) in files.iter().zip(&wired_b) {
            assert!(!text.contains(UUID), "{flavor}: {f} kept uuid A:\n{text}");
        }
        assert!(
            wired_b
                .iter()
                .any(|t| t.contains(&format!(".socket/vendor/pypi/{UUID_B}/"))),
            "{flavor}: wired to patch B: {wired_b:#?}"
        );
        assert!(
            !root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
            "{flavor}"
        );
        assert!(
            root.join(format!(".socket/vendor/pypi/{UUID_B}")).is_dir(),
            "{flavor}"
        );
        let ledger = std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap();
        assert!(
            ledger.contains(UUID_B) && !ledger.contains(UUID),
            "{flavor}: {ledger}"
        );

        // Re-running is settled: in sync, nothing rewritten.
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 0, "{flavor}: {env:#}");
        for (f, text) in files.iter().zip(&wired_b) {
            assert_eq!(
                &std::fs::read_to_string(root.join(f)).unwrap(),
                text,
                "{flavor}: {f}"
            );
        }

        let (code, env) = run_cli(&root, &["vendor", "--revert"], &[]);
        assert_eq!(code, 0, "{flavor}: revert after the re-vendor: {env:#}");
        for (f, text) in files.iter().zip(&originals) {
            assert_eq!(
                &std::fs::read_to_string(root.join(f)).unwrap(),
                text,
                "{flavor}: {f} restored to the user's original"
            );
        }
        assert!(
            !root.join(format!(".socket/vendor/pypi/{UUID_B}")).exists(),
            "{flavor}"
        );
    }
}

/// A Hatch guard unrelated to the old wiring (here the uv installer, which
/// Hatch reports under the same `pypi_hatch_unsupported` code, selected by
/// environment variable or by an environment's `installer` / `uv-path`
/// setting) refuses the superseding patch BEFORE patch A's wiring is
/// unwound: the project files, the ledger and patch A's artifact are left
/// exactly as they were, and no patch B wheel is built.
#[tokio::test]
async fn hatch_unrelated_guard_refuses_superseding_patch_before_unwinding() {
    const UUID_B: &str = "5c3e1a2b-7d4f-4e6a-9b8c-1d2e3f4a5b6d";
    const PATCHED_B: &[u8] = b"# six\nVERSION = '1.16.0'\nSOCKET_PATCHED = 2\n";
    const UV_PATH: &[(&str, &str)] = &[("HATCH_ENV_TYPE_VIRTUAL_UV_PATH", "/usr/bin/uv")];
    let cases = [
        ("env var", "", UV_PATH),
        (
            "installer",
            "\n[tool.hatch.envs.default]\ninstaller = \"uv\"\n",
            &[],
        ),
        (
            "uv-path",
            "\n[tool.hatch.envs.default]\nuv-path = \"/usr/bin/uv\"\n",
            &[],
        ),
    ];
    for (case, setting, extra) in cases {
        let (_tmp, root) = project();
        let files = stage_hatch(&root);
        vendor_project(&root, files);
        if !setting.is_empty() {
            let path = root.join("pyproject.toml");
            let wired = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, wired + setting).unwrap();
        }
        let wired_a: Vec<String> = files
            .iter()
            .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
            .collect();
        let ledger_a = std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap();

        stage_manifest_with(&root, UUID_B, PATCHED_B);
        let (code, env) = run_cli(&root, &["vendor"], extra);
        assert_eq!(code, 1, "{case}: {env:#}");
        let rendered = env.to_string();
        assert!(
            rendered.contains("pypi_hatch_unsupported") && rendered.contains("pip installer"),
            "{case}: the installer guard is the reported refusal: {env:#}"
        );
        for (f, text) in files.iter().zip(&wired_a) {
            assert_eq!(
                &std::fs::read_to_string(root.join(f)).unwrap(),
                text,
                "{case}: {f} untouched"
            );
        }
        assert_eq!(
            std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap(),
            ledger_a,
            "{case}"
        );
        assert!(
            root.join(format!(".socket/vendor/pypi/{UUID}")).is_dir(),
            "{case}"
        );
        assert!(
            !root.join(format!(".socket/vendor/pypi/{UUID_B}")).exists(),
            "{case}"
        );
    }
}

/// The uv lock rewrite needs the hosted wheel's METADATA. When it is
/// unavailable the rewrite cannot pin the package, so the staged takeover
/// is retracted: the package stays vendored (and patched), byte for byte,
/// and the run neither strands it unpatched nor fails.
/// A vendored uv project whose hosted wheel the API cannot serve.
async fn stranded_uv_project() -> (tempfile::TempDir, std::path::PathBuf, MockServer) {
    let (tmp, root) = project();
    std::fs::write(
        root.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\"]\n",
    )
    .unwrap();
    std::fs::write(
        root.join("uv.lock"),
        UV_LOCK
            .replace("WHEEL_SHA", WHEEL_SHA)
            .replace("SDIST_SHA", SDIST_SHA),
    )
    .unwrap();
    vendor_project(&root, &["uv.lock"]);
    let server = MockServer::start().await;
    mount_hosted_api(&server, false).await;
    (tmp, root, server)
}

/// The vendored wiring, ledger and artifact files of a project, byte for
/// byte.
fn vendored_snapshot(root: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let mut out: Vec<(String, Option<Vec<u8>>)> =
        ["uv.lock", "pyproject.toml", ".socket/vendor/state.json"]
            .iter()
            .map(|rel| (rel.to_string(), std::fs::read(root.join(rel)).ok()))
            .collect();
    let unit = root.join(format!(".socket/vendor/pypi/{UUID}"));
    let mut artifacts: Vec<(String, Option<Vec<u8>>)> = std::fs::read_dir(&unit)
        .map(|dir| {
            dir.flatten()
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        std::fs::read(e.path()).ok(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    artifacts.sort();
    out.push((
        "artifact files".into(),
        (!artifacts.is_empty()).then(Vec::new),
    ));
    out.extend(artifacts);
    out
}

#[tokio::test]
async fn uv_takeover_without_wheel_metadata_keeps_the_package_vendored() {
    for dry_run in [true, false] {
        let (_tmp, root, server) = stranded_uv_project().await;
        let before = vendored_snapshot(&root);
        assert!(
            before.iter().all(|(_, bytes)| bytes.is_some()),
            "the fixture is vendored: {before:?}"
        );
        let uri = server.uri();
        let mut args = hosted_scan_args(&uri);
        if dry_run {
            args.push("--dry-run");
        }
        let (code, env) = run_cli(&root, &args, &[]);
        let ctx = format!("dry_run={dry_run}: {env:#}");
        assert_eq!(code, 0, "a retracted takeover is not a failure: {ctx}");
        assert_eq!(hosted_pinned(&env), 0, "{ctx}");
        let text = env.to_string();
        assert!(!text.contains("redirect_takeover_unpatched"), "{ctx}");
        assert!(
            !text.contains("redirect_takeover_reverted_vendored")
                && !text.contains("redirect_would_revert_vendored"),
            "no takeover is announced: {ctx}"
        );
        assert!(text.contains("redirect_takeover_kept_vendored"), "{ctx}");
        assert!(
            hosted_skipped(&env).iter().any(|s| s["uuid"] == UUID),
            "the purl is skipped with its cause: {ctx}"
        );
        assert_eq!(
            vendored_snapshot(&root),
            before,
            "the vendored wiring, ledger and wheel stay byte-identical: {ctx}"
        );
    }
}

/// Human output for a retracted takeover: no "Migrated … to hosted"
/// progress line and no "keep the hosted patches" next steps.
#[tokio::test]
async fn retracted_takeover_human_output_is_not_a_migration() {
    let (_tmp, root, server) = stranded_uv_project().await;
    let uri = server.uri();
    let (code, stdout, stderr) = run_raw(&root, &hosted_scan_args(&uri), &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        !stderr.contains("Migrated pkg:pypi/six@1.16.0"),
        "a retracted package is not reported migrated:\n{stderr}"
    );
    assert!(
        !stdout.contains("keep the hosted patches") && !stdout.contains("Reinstall"),
        "no next steps for a retracted takeover:\n{stdout}"
    );
    assert!(stderr.contains("stays vendored"), "{stderr}");
}

/// The takeover's revert, the hosted pin and the vendored ledger reach the
/// disk in ONE journaled commit. A crash inside that commit (the journal
/// written, no file or the first file replaced) never leaves the package
/// unpatched in both modes: the next run that takes the apply lock finishes
/// the commit first, and the project ends purely hosted. Before, the revert
/// was written first and the hosted pin later, by separate writes.
#[tokio::test]
async fn a_crash_inside_the_takeover_commit_is_finished_by_the_next_run() {
    for failpoint in ["group_commit_journal", "group_commit_file@1"] {
        let (_tmp, root) = project();
        let files = stage_requirements(&root);
        vendor_project(&root, files);
        let vendored = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
        let server = MockServer::start().await;
        let hosted_url = mount_hosted_api(&server, true).await;
        let uri = server.uri();
        let (code, stdout, stderr) = run_raw(
            &root,
            &hosted_scan_args(&uri),
            &[("SOCKET_PATCH_FAILPOINT", failpoint)],
        );
        assert_eq!(
            code, 86,
            "{failpoint}: the run crashes inside the commit\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let journal = root.join(".socket/vendor/.commit-journal.json");
        assert!(journal.exists(), "{failpoint}: the commit is journaled");
        if failpoint == "group_commit_journal" {
            assert_eq!(
                std::fs::read_to_string(root.join("requirements.txt")).unwrap(),
                vendored,
                "nothing is replaced before the journal is complete"
            );
        }

        let (code, env) = run_cli(&root, &hosted_scan_args(&uri), &[]);
        assert_eq!(code, 0, "{failpoint}: the next run: {env:#}");
        assert!(!journal.exists(), "{failpoint}: the journal was replayed");
        let text = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
        assert!(
            text.contains(&hosted_url) && !text.contains(".socket/vendor/"),
            "{failpoint}: the project is purely hosted:\n{text}"
        );
        let state = std::fs::read_to_string(root.join(".socket/vendor/state.json"));
        assert!(
            state.as_deref().map_or(true, |s| !s.contains(UUID)),
            "{failpoint}: the ledger no longer claims the package: {state:?}"
        );
    }
}

/// A vendored requirements line edited since vendoring is left in place by
/// the revert (the artifact and ledger entry are kept). The takeover must
/// then refuse — keeping the ledger — rather than drop the entry and leave
/// the project half vendored with no record of it.
/// #721: a non-UTF-8 candidate file (here a UTF-16 `pip freeze` export
/// beside a vendored Poetry project) refuses the hosted run BEFORE the
/// takeover reverts anything, wet and `--dry-run` alike: refusing only at
/// the rewrite would leave the reverted poetry.lock unpatched in both modes.
#[tokio::test]
async fn undecodable_candidate_refuses_before_the_takeover_reverts() {
    let (_tmp, root) = project();
    std::fs::write(
        root.join("pyproject.toml"),
        "[tool.poetry]\nname = \"demo\"\nversion = \"0.1.0\"\ndescription = \"\"\nauthors = [\"x <x@x>\"]\npackage-mode = false\n\n[tool.poetry.dependencies]\npython = \">=3.9\"\nsix = \"1.16.0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("poetry.lock"),
        POETRY_LOCK
            .replace("WHEEL_SHA", WHEEL_SHA)
            .replace("SDIST_SHA", SDIST_SHA),
    )
    .unwrap();
    vendor_project(&root, &["poetry.lock", "pyproject.toml"]);
    let mut utf16 = vec![0xFF, 0xFE];
    for unit in "six==1.16.0\r\n".encode_utf16() {
        utf16.extend(unit.to_le_bytes());
    }
    std::fs::write(root.join("requirements.txt"), &utf16).unwrap();
    let lock = std::fs::read_to_string(root.join("poetry.lock")).unwrap();
    let state = root.join(".socket/vendor/state.json");

    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let uri = server.uri();
    for dry_run in [true, false] {
        let mut args = hosted_scan_args(&uri);
        if dry_run {
            args.push("--dry-run");
        }
        let (code, env) = run_cli(&root, &args, &[]);
        assert_eq!(code, 1, "dry_run={dry_run}: {env:#}");
        let text = env.to_string();
        assert!(
            text.contains("candidate_file_unreadable") && text.contains("requirements.txt"),
            "dry_run={dry_run}: {env:#}"
        );
        assert!(
            !text.contains("redirect_takeover_reverted_vendored"),
            "dry_run={dry_run}: nothing is reverted: {env:#}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("poetry.lock")).unwrap(),
            lock,
            "dry_run={dry_run}: the vendored lock is untouched"
        );
        assert!(std::fs::read_to_string(&state).unwrap().contains(UUID));
        assert!(root.join(format!(".socket/vendor/pypi/{UUID}")).exists());
        assert_eq!(std::fs::read(root.join("requirements.txt")).unwrap(), utf16);
    }
}

#[tokio::test]
async fn drifted_vendored_line_refuses_takeover() {
    let (_tmp, root) = project();
    std::fs::write(root.join("requirements.txt"), "idna==3.7\nsix==1.16.0\n").unwrap();
    vendor_project(&root, &["requirements.txt"]);
    let reqs = root.join("requirements.txt");
    let vendored = std::fs::read_to_string(&reqs).unwrap();
    let drifted = vendored.replacen(
        &format!("six-1.16.0-py3-none-any.whl"),
        "six-1.16.0-py3-none-any.whl ; python_version >= \"3\"",
        1,
    );
    assert_ne!(drifted, vendored, "the fixture edits the vendored line");
    std::fs::write(&reqs, &drifted).unwrap();
    let state = root.join(".socket/vendor/state.json");
    assert!(state.exists());

    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let (code, env) = hosted_scan(&root, &server);
    let text = env.to_string();
    assert!(
        !text.contains("redirect_takeover_reverted_vendored"),
        "no takeover is announced over drifted wiring: {env:#}"
    );
    assert!(text.contains("redirect_vendored_revert_failed"), "{env:#}");
    assert_eq!(hosted_pinned(&env), 0, "{env:#}");
    assert_eq!(
        code, 0,
        "a refused takeover keeps the package vendored: {env:#}"
    );
    assert!(
        std::fs::read_to_string(&state).unwrap().contains(UUID),
        "the ledger entry is kept"
    );
    assert!(
        root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
        "the vendored artifact is kept"
    );
}

/// `--dry-run` predicts the drifted-wiring refusal instead of previewing a
/// takeover the wet run would refuse.
#[tokio::test]
async fn dry_run_predicts_drifted_takeover_refusal() {
    let (_tmp, root) = project();
    std::fs::write(root.join("requirements.txt"), "idna==3.7\nsix==1.16.0\n").unwrap();
    vendor_project(&root, &["requirements.txt"]);
    let reqs = root.join("requirements.txt");
    let vendored = std::fs::read_to_string(&reqs).unwrap();
    let drifted = vendored.replacen(
        "six-1.16.0-py3-none-any.whl",
        "six-1.16.0-py3-none-any.whl ; python_version >= \"3\"",
        1,
    );
    std::fs::write(&reqs, &drifted).unwrap();

    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let uri = server.uri();
    let mut args = hosted_scan_args(&uri);
    args.push("--dry-run");
    let (_, env) = run_cli(&root, &args, &[]);
    let text = env.to_string();
    assert!(
        !text.contains("redirect_would_revert_vendored"),
        "no takeover is previewed over drifted wiring: {env:#}"
    );
    assert!(text.contains("redirect_vendored_revert_failed"), "{env:#}");
    assert_eq!(hosted_pinned(&env), 0, "{env:#}");
    assert_eq!(
        std::fs::read_to_string(&reqs).unwrap(),
        drifted,
        "dry run writes nothing"
    );
}

/// The vendored ledger cannot be updated (a read-only `.socket/vendor/`):
/// the revert, the hosted pin and the ledger are one commit, which fails
/// before it replaces anything. The run fails and nothing changed, so the
/// package stays vendored and patched — never unpatched in both modes.
#[cfg(unix)]
#[tokio::test]
async fn ledger_update_failure_changes_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_tmp, root) = project();
    std::fs::write(root.join("requirements.txt"), "six==1.16.0\n").unwrap();
    vendor_project(&root, &["requirements.txt"]);
    let vendored = std::fs::read(root.join("requirements.txt")).unwrap();
    let state = std::fs::read(root.join(".socket/vendor/state.json")).unwrap();
    let vendor_dir = root.join(".socket/vendor");
    let set_mode = |mode| {
        std::fs::set_permissions(&vendor_dir, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    set_mode(0o555);
    let probe = vendor_dir.join(".probe");
    if std::fs::write(&probe, b"").is_ok() {
        // Permissions are not enforced (running as root): the ledger write
        // cannot be made to fail this way.
        let _ = std::fs::remove_file(&probe);
        set_mode(0o755);
        eprintln!("skipped: directory permissions are not enforced for this user");
        return;
    }

    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let (code, env) = hosted_scan(&root, &server);
    set_mode(0o755);
    assert_eq!(code, 1, "{env:#}");
    assert_eq!(env["status"], "error", "{env:#}");
    assert!(
        !env.to_string().contains("redirect_takeover_unpatched"),
        "{env:#}"
    );
    assert_eq!(
        std::fs::read(root.join("requirements.txt")).unwrap(),
        vendored
    );
    assert_eq!(
        std::fs::read(root.join(".socket/vendor/state.json")).unwrap(),
        state
    );
    assert!(root.join(format!(".socket/vendor/pypi/{UUID}")).exists());
}

// ── `vendor --check` wiring audit (#725) ─────────────────────────────────

/// Vendor the staged project, confirm `vendor --check` passes, then put
/// the wiring files back to their pre-vendor bytes — what `pipenv lock`,
/// `poetry lock`, `uv lock` or a hand-edited requirements.txt leave behind —
/// and require `vendor --check` to fail: the committed wheel is intact, but
/// nothing installs it any more, so a fresh install is unpatched.
fn assert_check_catches_relock(root: &Path, files: &[&str]) {
    let pristine: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(root.join(f)).unwrap())
        .collect();
    vendor_project(root, files);

    let (code, env) = run_cli(root, &["vendor", "--check"], &[]);
    assert_eq!(code, 0, "wired project passes: {env:#}");
    assert_eq!(env["events"][0]["errorCode"], "vendor_check_ok", "{env:#}");

    for (f, bytes) in files.iter().zip(&pristine) {
        std::fs::write(root.join(f), bytes).unwrap();
    }
    let (code, env) = run_cli(root, &["vendor", "--check"], &[]);
    assert_eq!(code, 1, "{files:?} no longer wire the artifact: {env:#}");
    let event = &env["events"][0];
    assert_eq!(event["action"], "failed", "{env:#}");
    assert_eq!(event["errorCode"], "vendor_check_failed", "{env:#}");
    assert!(
        event["reason"]
            .as_str()
            .is_some_and(|r| r.contains("wiring")),
        "the failure names the missing wiring: {env:#}"
    );
    assert_eq!(env["summary"]["failed"], 1, "{env:#}");
}

#[tokio::test]
async fn vendor_check_fails_after_pipenv_relock() {
    let (_tmp, root) = project();
    let files = stage_pipenv(&root);
    assert_check_catches_relock(&root, files);

    // Human mode must not claim the wiring was verified.
    let (code, stdout, stderr) = run_raw(&root, &["vendor", "--check"], &[]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        !stdout.contains("wiring verified"),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[tokio::test]
async fn vendor_check_fails_after_requirements_rewrite() {
    let (_tmp, root) = project();
    let files = stage_requirements(&root);
    assert_check_catches_relock(&root, files);
}

#[tokio::test]
async fn vendor_check_fails_after_poetry_relock() {
    let (_tmp, root) = project();
    let files = stage_poetry(&root);
    assert_check_catches_relock(&root, files);
}

#[tokio::test]
async fn vendor_check_fails_after_uv_relock() {
    let (_tmp, root) = project();
    let files = stage_uv(&root);
    assert_check_catches_relock(&root, files);
}

/// #1374: a half-unwound uv pair (pyproject.toml and the six unit back on
/// PyPI, but the root requires-dist still routing through the wheel, as a
/// revert left it once `uv add` had promoted a vendored transitive) fails
/// `vendor --check`, and the reason names uv.lock instead of claiming no
/// file references the artifact.
#[tokio::test]
async fn vendor_check_names_the_file_of_a_half_unwound_uv_pair() {
    let (_tmp, root) = project();
    let files = stage_uv(&root);
    let pristine_pyproject = std::fs::read_to_string(root.join("pyproject.toml")).unwrap();
    let pristine_lock = std::fs::read_to_string(root.join("uv.lock")).unwrap();
    vendor_project(&root, files);
    let wired_lock = std::fs::read_to_string(root.join("uv.lock")).unwrap();
    let wired_element = wired_lock
        .lines()
        .find(|l| l.starts_with("requires-dist = ") && l.contains(".socket/vendor/pypi/"))
        .expect("the wired root requires-dist element");
    std::fs::write(root.join("pyproject.toml"), &pristine_pyproject).unwrap();
    std::fs::write(
        root.join("uv.lock"),
        pristine_lock.replace(
            "requires-dist = [{ name = \"six\", specifier = \"==1.16.0\" }]",
            wired_element,
        ),
    )
    .unwrap();

    let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
    assert_eq!(code, 1, "{env:#}");
    let event = &env["events"][0];
    assert_eq!(event["errorCode"], "vendor_check_failed", "{env:#}");
    let reason = event["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("wiring incomplete") && reason.contains("uv.lock still resolves"),
        "{env:#}"
    );
    assert!(
        !reason.contains("no lockfile or config references"),
        "{env:#}"
    );
}

#[tokio::test]
async fn vendor_check_fails_after_hatch_dependency_reset() {
    let (_tmp, root) = project();
    let files = stage_hatch(&root);
    assert_check_catches_relock(&root, files);
}

/// #1368: a `uv export` requirements.txt beside `uv.lock` is an install
/// source of its own (Docker / plain pip). `vendor` wires its exact pin to
/// the same committed wheel as uv.lock, `vendor --check` passes with no
/// contest, a re-run is settled, and `vendor --revert` restores all three
/// files byte for byte.
#[tokio::test]
async fn uv_requirements_export_is_wired_with_the_lock() {
    let export = "six==1.16.0 \\\n    --hash=sha256:WHEEL_SHA\n".replace("WHEEL_SHA", WHEEL_SHA);
    let (_tmp, root) = project();
    let files = stage_uv(&root);
    std::fs::write(root.join("requirements.txt"), &export).unwrap();
    let originals: Vec<(&str, Vec<u8>)> = files
        .iter()
        .chain(&["requirements.txt"])
        .map(|f| (*f, std::fs::read(root.join(f)).unwrap()))
        .collect();
    stage_manifest(&root);
    let needle = format!(".socket/vendor/pypi/{UUID}/");

    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "{env:#}");
    for file in ["uv.lock", "requirements.txt"] {
        assert!(
            std::fs::read_to_string(root.join(file))
                .unwrap()
                .contains(&needle),
            "{file} is wired: {env:#}"
        );
    }
    assert!(
        !env.to_string().contains("pypi_multiple_lockfiles"),
        "the export is wired, not an unpatched loser: {env:#}"
    );

    let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
    assert_eq!(code, 0, "both install sources are wired: {env:#}");

    // Re-running is settled: nothing rewritten.
    let wired = std::fs::read(root.join("requirements.txt")).unwrap();
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(std::fs::read(root.join("requirements.txt")).unwrap(), wired);

    let (code, env) = run_cli(&root, &["vendor", "--revert"], &[]);
    assert_eq!(code, 0, "{env:#}");
    for (file, bytes) in &originals {
        assert_eq!(
            &std::fs::read(root.join(file)).unwrap(),
            bytes,
            "{file} is restored"
        );
    }
    assert!(!root.join(format!(".socket/vendor/pypi/{UUID}")).exists());
}

/// #1120: a `requirements.txt` exported beside `uv.lock` pins the
/// package from PyPI. `uv export > requirements.txt` in Windows
/// PowerShell 5.1 writes it as UTF-16 with a byte-order mark, which pip
/// and uv read like its UTF-8 twin but the requirements wiring refuses to
/// rewrite, so the uv-only wiring leaves installs from it unpatched:
/// `vendor` must name it (`pypi_multiple_lockfiles`) and `vendor --check`
/// must fail on the contested wiring, not pass as if the file were absent.
/// (Its UTF-8 twin is wired with the lock, #1368.)
#[tokio::test]
async fn uv_requirements_export_contests_the_wiring_in_utf16() {
    let text = "six==1.16.0\r\n";
    let le: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let be: Vec<u8> = [0xFE, 0xFF]
        .into_iter()
        .chain(text.encode_utf16().flat_map(u16::to_be_bytes))
        .collect();
    for (case, bytes) in [("utf-16 le", le), ("utf-16 be", be)] {
        let (_tmp, root) = project();
        stage_uv(&root);
        std::fs::write(root.join("requirements.txt"), &bytes).unwrap();
        stage_manifest(&root);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 0, "{case}: {env:#}");
        assert!(
            std::fs::read_to_string(root.join("uv.lock"))
                .unwrap()
                .contains(&format!(".socket/vendor/pypi/{UUID}/")),
            "{case}: uv.lock is wired: {env:#}"
        );
        assert!(
            env.to_string().contains("pypi_multiple_lockfiles"),
            "{case}: vendor names requirements.txt as an unpatched install source: {env:#}"
        );

        let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
        assert_eq!(
            code, 1,
            "{case}: requirements.txt installs unpatched: {env:#}"
        );
        let event = &env["events"][0];
        assert_eq!(event["errorCode"], "vendor_check_failed", "{case}: {env:#}");
        let reason = event["reason"].as_str().unwrap_or_default();
        assert!(
            reason.contains("wiring contested") && reason.contains("requirements.txt"),
            "{case}: {env:#}"
        );
        // The vendored file is left as the user wrote it.
        assert_eq!(
            std::fs::read(root.join("requirements.txt")).unwrap(),
            bytes,
            "{case}"
        );
    }
}

/// #699: hosted mode rewrites only the ROOT `requirements.txt`, while
/// vendored mode also wires a pin in a `-r` include or appends a managed
/// `(transitive)` line. A vendored → hosted takeover of such a pin used to
/// revert the vendored wiring first and then find no root entry to pin,
/// stranding the package unpatched (exit 1). It must be refused BEFORE the
/// revert — the vendored patch, ledger entry and wheel are kept — and the
/// dry run must predict that refusal instead of a clean takeover.
async fn assert_unreachable_takeover_refused(root: &Path, wired: &str, dry_run: bool) {
    assert_takeover_refused(
        root,
        &[wired, "requirements.txt"],
        "redirect_requirements_takeover_unreachable",
        dry_run,
    )
    .await;
}

/// A vendored → hosted takeover the hosted rewriter cannot carry through
/// is refused BEFORE the revert, in the wet run and the dry run alike:
/// the refusal `code` is named, nothing is redirected, the run exits 0,
/// and every wiring file in `files`, the ledger entry and the vendored
/// wheel are kept byte for byte.
async fn assert_takeover_refused(root: &Path, files: &[&str], code_name: &str, dry_run: bool) {
    assert_takeover_refused_serving(root, files, code_name, dry_run, WHEEL).await;
}

/// [`assert_takeover_refused`] with the hosted API granting `wheel_name`.
async fn assert_takeover_refused_serving(
    root: &Path,
    files: &[&str],
    code_name: &str,
    dry_run: bool,
    wheel_name: &str,
) {
    let before: Vec<String> = files
        .iter()
        .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
        .collect();
    let state = root.join(".socket/vendor/state.json");
    let server = MockServer::start().await;
    mount_hosted_api_serving(&server, true, wheel_name).await;
    let uri = server.uri();
    let mut args = hosted_scan_args(&uri);
    if dry_run {
        args.push("--dry-run");
    }
    let (code, env) = run_cli(root, &args, &[]);
    let text = env.to_string();
    assert!(
        !text.contains("redirect_would_revert_vendored")
            && !text.contains("redirect_takeover_reverted_vendored"),
        "no takeover over an entry hosted mode cannot pin: {env:#}"
    );
    assert!(
        !text.contains("redirect_takeover_unpatched"),
        "the package is never stranded: {env:#}"
    );
    assert!(text.contains(code_name), "the refusal is named: {env:#}");
    assert_eq!(hosted_pinned(&env), 0, "{env:#}");
    assert_eq!(
        code, 0,
        "a refused takeover keeps the package vendored: {env:#}"
    );
    for (f, before) in files.iter().zip(&before) {
        assert_eq!(
            &std::fs::read_to_string(root.join(f)).unwrap(),
            before,
            "{f}: the vendored wiring is kept"
        );
    }
    assert!(
        std::fs::read_to_string(&state).unwrap().contains(UUID),
        "the ledger entry is kept"
    );
    assert!(
        root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
        "the vendored artifact is kept"
    );
}

fn include_project() -> (tempfile::TempDir, std::path::PathBuf) {
    let (tmp, root) = project();
    std::fs::write(root.join("requirements.txt"), "-r base.txt\nidna==3.7\n").unwrap();
    std::fs::write(root.join("base.txt"), "six==1.16.0\n").unwrap();
    vendor_project(&root, &["base.txt"]);
    (tmp, root)
}

fn transitive_project() -> (tempfile::TempDir, std::path::PathBuf) {
    let (tmp, root) = project();
    std::fs::write(root.join("requirements.txt"), "idna==3.7\n").unwrap();
    std::fs::write(root.join("requirements-dev.txt"), "six==1.16.0\n").unwrap();
    vendor_project(&root, &["requirements.txt"]);
    assert!(
        std::fs::read_to_string(root.join("requirements.txt"))
            .unwrap()
            .contains("(transitive)"),
        "vendor appended a managed transitive line"
    );
    (tmp, root)
}

#[tokio::test]
async fn include_pin_takeover_is_refused_before_revert() {
    let (_tmp, root) = include_project();
    assert_unreachable_takeover_refused(&root, "base.txt", false).await;
}

#[tokio::test]
async fn dry_run_predicts_include_pin_takeover_refusal() {
    let (_tmp, root) = include_project();
    assert_unreachable_takeover_refused(&root, "base.txt", true).await;
}

#[tokio::test]
async fn transitive_line_takeover_is_refused_before_revert() {
    let (_tmp, root) = transitive_project();
    assert_unreachable_takeover_refused(&root, "requirements.txt", false).await;
}

#[tokio::test]
async fn dry_run_predicts_transitive_line_takeover_refusal() {
    let (_tmp, root) = transitive_project();
    assert_unreachable_takeover_refused(&root, "requirements.txt", true).await;
}

/// Control for #699: a vendored pin in the root file is still taken over,
/// and the dry run still previews it.
#[tokio::test]
async fn dry_run_previews_root_pin_takeover() {
    let (_tmp, root) = project();
    std::fs::write(root.join("requirements.txt"), "idna==3.7\nsix==1.16.0\n").unwrap();
    vendor_project(&root, &["requirements.txt"]);
    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let uri = server.uri();
    let mut args = hosted_scan_args(&uri);
    args.push("--dry-run");
    let (code, env) = run_cli(&root, &args, &[]);
    assert_eq!(code, 0, "{env:#}");
    assert!(
        env.to_string().contains("redirect_would_revert_vendored"),
        "{env:#}"
    );
    assert_eq!(hosted_pinned(&env), 1, "{env:#}");
}

/// uv.lock resolving `six` 1.17.0, either as a direct `six>=1.15` or
/// through `python-dateutil`, while the manifest patches `six@1.16.0`.
const UV_LOCK_DRIFTED_DIRECT: &str = r#"version = 1
revision = 2
requires-python = ">=3.9"

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.metadata]
requires-dist = [{ name = "six", specifier = ">=1.15" }]

[[package]]
name = "six"
version = "1.17.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/94/e7/b2c673351809dca68a0e064b6af791aa332cf192da575fd474ed7d6f16a2/six-1.17.0.tar.gz", hash = "sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81", size = 34031, upload-time = "2024-12-04T17:35:28.174Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/six-1.17.0-py2.py3-none-any.whl", hash = "sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274", size = 11050, upload-time = "2024-12-04T17:35:26.475Z" },
]
"#;

const UV_LOCK_DRIFTED_TRANSITIVE: &str = r#"version = 1
revision = 2
requires-python = ">=3.9"

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "python-dateutil" },
]

[package.metadata]
requires-dist = [{ name = "python-dateutil", specifier = "==2.9.0.post0" }]

[[package]]
name = "python-dateutil"
version = "2.9.0.post0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "six" },
]
sdist = { url = "https://files.pythonhosted.org/packages/66/c0/0c8b6ad9f17a802ee498c46e004a0eb49bc148f2fd230864601a86dcf6db/python-dateutil-2.9.0.post0.tar.gz", hash = "sha256:37dd54208da7e1cd875388217d5e00ebd4179249f90fb72437e91a35459a0ad3", size = 342432, upload-time = "2024-03-01T18:36:20.211Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/ec/57/56b9bcc3c9c6a792fcbaf139543cee77261f3651ca9da0c93f5c1221264b/python_dateutil-2.9.0.post0-py2.py3-none-any.whl", hash = "sha256:a8b2bc7bffae282281c8140a97d3aa9c14da0b136dfe83f850eea9a5f7470427", size = 229892, upload-time = "2024-03-01T18:36:18.57Z" },
]

[[package]]
name = "six"
version = "1.17.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/94/e7/b2c673351809dca68a0e064b6af791aa332cf192da575fd474ed7d6f16a2/six-1.17.0.tar.gz", hash = "sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81", size = 34031, upload-time = "2024-12-04T17:35:28.174Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/six-1.17.0-py2.py3-none-any.whl", hash = "sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274", size = 11050, upload-time = "2024-12-04T17:35:26.475Z" },
]
"#;

/// The lock's `six` `[[package]]` unit (its last one), without the final
/// newline: the fragment a `uv_lock_package` ledger record holds.
fn six_unit(lock: &str) -> &str {
    lock[lock.find("[[package]]\nname = \"six\"\n").unwrap()..].trim_end()
}

/// A uv project declaring `dependency`, with `lock` as its uv.lock.
fn uv_project(dependency: &str, lock: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let (tmp, root) = project();
    std::fs::write(
        root.join("pyproject.toml"),
        format!(
            "[project]\nname = \"demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"{dependency}\"]\n"
        ),
    )
    .unwrap();
    std::fs::write(root.join("uv.lock"), lock).unwrap();
    (tmp, root)
}

/// #723: a uv project whose lock resolved `six` 1.17.0 while the manifest
/// patched `six@1.16.0`, as earlier releases vendored it: the
/// lock entry pinned down to the patch version, and the 1.17.0 entry in the
/// ledger as its pre-vendor original. Vendored uv now refuses such a patch
/// (see `uv_patch_for_another_version_than_the_lock_is_refused`), so the
/// state is rebuilt from a lock at 1.16.0 and the ledger given the 1.17.0
/// entry those releases recorded.
fn drifted_uv_project(dependency: &str, lock: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let locked = six_unit(lock);
    let patched = six_unit(UV_LOCK)
        .replace("WHEEL_SHA", WHEEL_SHA)
        .replace("SDIST_SHA", SDIST_SHA);
    let (tmp, root) = uv_project(dependency, &lock.replace(locked, &patched));
    vendor_project(&root, &["uv.lock", "pyproject.toml"]);
    let state_path = root.join(".socket/vendor/state.json");
    let mut state: Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    let records: Vec<&mut Value> = state["entries"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .flat_map(|entry| entry["wiring"].as_array_mut().unwrap().iter_mut())
        .filter(|record| record["kind"] == "uv_lock_package")
        .collect();
    let [record] = records.try_into().expect("one package record");
    assert_eq!(record["original"], json!(patched), "{record:#}");
    record["original"] = json!(locked);
    std::fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    (tmp, root)
}

/// A manifest patch for another release of a package than uv.lock resolves
/// (an entry a dependency bump left behind) is refused, declared or
/// transitive: wiring it would move the lock entry, and with it the
/// project's install, back to the patch's version. `vendor` used to exit 0
/// with the lock at `six` 1.16.0. Nothing is written and no artifact stays.
#[test]
fn uv_patch_for_another_version_than_the_lock_is_refused() {
    for (dependency, lock) in [
        ("six>=1.15", UV_LOCK_DRIFTED_DIRECT),
        ("python-dateutil==2.9.0.post0", UV_LOCK_DRIFTED_TRANSITIVE),
    ] {
        let (_tmp, root) = uv_project(dependency, lock);
        let pyproject = std::fs::read_to_string(root.join("pyproject.toml")).unwrap();
        stage_manifest(&root);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 1, "{dependency}: {env:#}");
        let failed: Vec<&Value> = env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["action"] == "failed")
            .collect();
        assert!(
            matches!(failed.as_slice(), [e]
                if e["purl"] == PURL
                    && e["errorCode"] == "pypi_uv_lock_package_missing"
                    && e["error"].as_str().is_some_and(|d| d.contains("1.17.0"))),
            "{dependency}: {env:#}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("uv.lock")).unwrap(),
            lock,
            "{dependency}: the lock keeps the release it resolves"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("pyproject.toml")).unwrap(),
            pyproject,
            "{dependency}"
        );
        assert!(
            !root.join(".socket/vendor/pypi").exists(),
            "{dependency}: no artifact is left behind"
        );
    }
}

/// With patches for two releases of one package in the manifest, the one
/// for the release uv.lock resolves is the one wired, and the lock entry
/// keeps its version. The other is refused: it used to be wired first,
/// which pinned the lock down and then blocked the right patch
/// (`pypi_uv_source_already_exists`).
#[test]
fn uv_patch_for_the_locked_version_is_the_one_wired() {
    const UUID_NEXT: &str = "5c3e1a2b-7d4f-4e6a-9b8c-1d2e3f4a5b6e";
    const PURL_NEXT: &str = "pkg:pypi/six@1.17.0";
    const ORIG_NEXT: &[u8] = b"# six\nVERSION = '1.17.0'\n";
    const PATCHED_NEXT: &[u8] = b"# six\nVERSION = '1.17.0'\nSOCKET_PATCHED = 1\n";
    let (_tmp, root) = uv_project("six>=1.15", UV_LOCK_DRIFTED_DIRECT);
    stage_manifest(&root);
    let manifest_path = root.join(".socket/manifest.json");
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let after = compute_git_sha256_from_bytes(PATCHED_NEXT);
    manifest["patches"][PURL_NEXT] = json!({
        "uuid": UUID_NEXT,
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": { "six.py": {
            "beforeHash": compute_git_sha256_from_bytes(ORIG_NEXT),
            "afterHash": after,
        }},
        "vulnerabilities": {},
        "description": "pypi mode takeover fixture",
        "license": "MIT",
        "tier": "free"
    });
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(root.join(".socket/blobs").join(after), PATCHED_NEXT).unwrap();

    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 1, "the stale patch is still reported: {env:#}");
    let outcome = |purl: &str| -> Vec<(String, String)> {
        env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["purl"] == purl && e["action"] != "skipped")
            .map(|e| {
                (
                    e["action"].as_str().unwrap_or_default().to_string(),
                    e["errorCode"].as_str().unwrap_or_default().to_string(),
                )
            })
            .collect()
    };
    assert_eq!(
        outcome(PURL),
        [(
            "failed".to_string(),
            "pypi_uv_lock_package_missing".to_string()
        )],
        "{env:#}"
    );
    assert!(
        matches!(outcome(PURL_NEXT).as_slice(), [(action, code)] if action != "failed" && code.is_empty()),
        "{env:#}"
    );
    let lock = std::fs::read_to_string(root.join("uv.lock")).unwrap();
    assert!(
        lock.contains(&format!(
            "name = \"six\"\nversion = \"1.17.0\"\nsource = {{ path = \".socket/vendor/pypi/{UUID_NEXT}/six-1.17.0-"
        )),
        "{lock}"
    );
    assert!(!lock.contains(UUID) && !lock.contains("1.16.0"), "{lock}");
    assert!(!root.join(format!(".socket/vendor/pypi/{UUID}")).exists());

    // A re-run changes nothing: the wired patch is in sync, the stale one
    // is refused again.
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 1, "{env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("uv.lock")).unwrap(),
        lock,
        "{env:#}"
    );

    // The revert brings the lock's own entry back.
    let (code, env) = run_cli(&root, &["vendor", "--revert"], &[]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("uv.lock")).unwrap(),
        UV_LOCK_DRIFTED_DIRECT
    );
}

fn drifted_uv_direct() -> (tempfile::TempDir, std::path::PathBuf) {
    drifted_uv_project("six>=1.15", UV_LOCK_DRIFTED_DIRECT)
}

fn drifted_uv_transitive() -> (tempfile::TempDir, std::path::PathBuf) {
    drifted_uv_project("python-dateutil==2.9.0.post0", UV_LOCK_DRIFTED_TRANSITIVE)
}

#[tokio::test]
async fn uv_pinned_down_direct_takeover_is_refused_before_revert() {
    let (_tmp, root) = drifted_uv_direct();
    assert_takeover_refused(
        &root,
        &["uv.lock", "pyproject.toml"],
        "redirect_uv_takeover_version_unreachable",
        false,
    )
    .await;
}

#[tokio::test]
async fn dry_run_predicts_uv_pinned_down_direct_takeover_refusal() {
    let (_tmp, root) = drifted_uv_direct();
    assert_takeover_refused(
        &root,
        &["uv.lock", "pyproject.toml"],
        "redirect_uv_takeover_version_unreachable",
        true,
    )
    .await;
}

#[tokio::test]
async fn uv_pinned_down_transitive_takeover_is_refused_before_revert() {
    let (_tmp, root) = drifted_uv_transitive();
    assert_takeover_refused(
        &root,
        &["uv.lock", "pyproject.toml"],
        "redirect_uv_takeover_version_unreachable",
        false,
    )
    .await;
}

#[tokio::test]
async fn dry_run_predicts_uv_pinned_down_transitive_takeover_refusal() {
    let (_tmp, root) = drifted_uv_transitive();
    assert_takeover_refused(
        &root,
        &["uv.lock", "pyproject.toml"],
        "redirect_uv_takeover_version_unreachable",
        true,
    )
    .await;
}

/// A Poetry 0.12 lock: no `lock-version`, hashes in `[metadata.hashes]`.
const POETRY_0_LOCK: &str = r#"[[package]]
category = "main"
description = "Python 2 and 3 compatibility utilities"
name = "six"
optional = false
python-versions = ">=2.7, !=3.0.*, !=3.1.*, !=3.2.*"
version = "1.16.0"

[metadata]
content-hash = "4b42a89b7ff7b26511b06acdc458dbd85312e5083db8f212b017482bc68cdd01"
python-versions = ">=3.9"

[metadata.hashes]
six = ["sha256:WHEEL_SHA", "sha256:SDIST_SHA"]
"#;

/// #945: vendored mode supports a Poetry 0.12 lock, hosted mode refuses
/// every one of them.
fn poetry_0_project() -> (tempfile::TempDir, std::path::PathBuf) {
    let (tmp, root) = project();
    let files = stage_poetry(&root);
    std::fs::write(
        root.join("poetry.lock"),
        POETRY_0_LOCK
            .replace("WHEEL_SHA", WHEEL_SHA)
            .replace("SDIST_SHA", SDIST_SHA),
    )
    .unwrap();
    vendor_project(&root, files);
    (tmp, root)
}

#[tokio::test]
async fn poetry_0_lock_takeover_is_refused_before_revert() {
    let (_tmp, root) = poetry_0_project();
    assert_takeover_refused(
        &root,
        &["poetry.lock", "pyproject.toml"],
        "redirect_poetry_lock_unsupported",
        false,
    )
    .await;
}

#[tokio::test]
async fn dry_run_predicts_poetry_0_lock_takeover_refusal() {
    let (_tmp, root) = poetry_0_project();
    assert_takeover_refused(
        &root,
        &["poetry.lock", "pyproject.toml"],
        "redirect_poetry_lock_unsupported",
        true,
    )
    .await;
}

/// #701 / #932: a hosted grant that is a platform-tagged wheel is never
/// pinned, so a vendored → hosted takeover onto it must be refused BEFORE
/// the revert (keeping the vendored patch) instead of stranding the
/// package unpatched — on the dry run too.
#[tokio::test]
async fn platform_wheel_takeover_is_refused_before_revert() {
    const PLATFORM: &str = "six-1.16.0-cp311-cp311-manylinux_2_17_x86_64.whl";
    for dry_run in [true, false] {
        let (_tmp, root) = project();
        let files = stage_requirements(&root);
        vendor_project(&root, files);
        assert_takeover_refused_serving(
            &root,
            &["requirements.txt"],
            "redirect_pypi_platform_wheel",
            dry_run,
            PLATFORM,
        )
        .await;
    }
}

/// #612: a Pipenv project with a `requirements.txt` exported beside its
/// lock (`pipenv requirements`). Hosted mode pins both; the hosted →
/// vendored takeover (`vendor` over the hosted project) must leave both
/// patched too: `Pipfile.lock` and the export's pin both refer to the
/// vendored wheel, and no install source is left UNPATCHED.
#[tokio::test]
async fn pipenv_hosted_to_vendored_keeps_the_requirements_patched() {
    let (_tmp, root) = project();
    stage_pipenv(&root);
    std::fs::write(
        root.join("requirements.txt"),
        "-i https://pypi.org/simple\nsix==1.16.0\n",
    )
    .unwrap();
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(code, 0, "hosted scan: {env:#}");
    let hosted_reqs = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
    assert!(
        hosted_reqs.contains(&hosted_url),
        "hosted mode pins requirements.txt too:\n{hosted_reqs}\n{env:#}"
    );

    stage_manifest(&root);
    // The takeover recognizes the pin only under `--patch-server-url`,
    // which also rehosts the prebuilt download: serve the vendored wheel
    // from the same mock.
    prebuilt_common::mount_project(&server, &root).await;
    mount_patch_view(&server).await;
    let uri = server.uri();
    let mut args = vec!["vendor", "--patch-server-url", &uri, "--vendor-url", &uri];
    args.extend(api_args(&uri));
    let (code, env) = run_cli(&root, &args, &[]);
    assert_eq!(code, 0, "vendor takeover: {env:#}");
    let lock = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    assert!(
        lock.contains(&format!(".socket/vendor/pypi/{UUID}/")),
        "Pipfile.lock is wired to the vendored wheel:\n{lock}\n{env:#}"
    );
    let reqs = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
    assert!(
        reqs.contains(&format!(".socket/vendor/pypi/{UUID}/")) && !reqs.contains(&hosted_url),
        "requirements.txt is wired to the vendored wheel too:\n{reqs}\n{env:#}"
    );
    assert!(
        !env.to_string().contains("UNPATCHED"),
        "no install source is left unpatched: {env:#}"
    );
}

/// The path a patch mirror (an Artifactory remote repository of the patch
/// server) is served under on its host.
const MIRROR_PREFIX: &str = "/artifactory/socket-patch";

/// The hosted → vendored takeover of a Pipenv project whose pins a hosted
/// run wrote through a patch mirror (`--patch-mirror-url`): `vendor` with
/// the same mirror reads the mirrored `Pipfile.lock` entry as the hosted
/// pin it is, restores it and wires the vendored wheel, as it does a pin
/// on the patch server.
#[tokio::test]
async fn pipenv_hosted_through_a_mirror_to_vendored() {
    let (_tmp, root) = project();
    stage_pipenv(&root);
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let mirror = MockServer::start().await;
    Mock::given(method("HEAD"))
        .and(path_regex(format!("^{MIRROR_PREFIX}/patch/pypi/")))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mirror)
        .await;
    let base = format!("{}{MIRROR_PREFIX}", mirror.uri());
    let mirrored_url = hosted_url.replace(&server.uri(), &base);

    let uri = server.uri();
    let mut args = hosted_scan_args(&uri);
    args.extend(["--patch-mirror-url", &base]);
    let (code, env) = run_cli(&root, &args, &[]);
    assert_eq!(code, 0, "hosted scan through the mirror: {env:#}");
    let lock = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    assert!(
        lock.contains(&mirrored_url),
        "hosted mode pins Pipfile.lock through the mirror:\n{lock}\n{env:#}"
    );

    stage_manifest(&root);
    prebuilt_common::mount_project(&server, &root).await;
    mount_patch_view(&server).await;
    // The mirror alone, as an operator runs it: no `--patch-server-url`.
    let mut args = vec!["vendor", "--vendor-url", &uri, "--patch-mirror-url", &base];
    args.extend(api_args(&uri));
    let (code, env) = run_cli(&root, &args, &[]);
    assert_eq!(code, 0, "vendor takeover through the mirror: {env:#}");
    let lock = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    assert!(
        lock.contains(&format!(".socket/vendor/pypi/{UUID}/")) && !lock.contains(&base),
        "Pipfile.lock is wired to the vendored wheel:\n{lock}\n{env:#}"
    );
}

/// The mirror is matched by its base, never by its host alone: a
/// `Pipfile.lock` entry in the patch server's path shape in another
/// repository of the mirror's host is the project's own file reference.
/// `vendor` with the mirror neither takes it over nor wires over it, and
/// leaves the lock as it was.
#[tokio::test]
async fn pipenv_vendor_leaves_a_pin_elsewhere_on_the_mirrors_host_alone() {
    let (_tmp, root) = project();
    stage_pipenv(&root);
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let mirror = MockServer::start().await;
    let base = format!("{}{MIRROR_PREFIX}", mirror.uri());
    let fork = hosted_url.replace(
        &server.uri(),
        &format!("{}/artifactory/pypi-local", mirror.uri()),
    );
    let lock = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    let mut doc: Value = serde_json::from_str(&lock).unwrap();
    let six = doc["default"]["six"].as_object_mut().unwrap();
    six.remove("version");
    six.insert("file".into(), Value::String(fork.clone()));
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(root.join("Pipfile.lock"), &text).unwrap();

    stage_manifest(&root);
    prebuilt_common::mount_project(&server, &root).await;
    mount_patch_view(&server).await;
    let uri = server.uri();
    let mut args = vec!["vendor", "--vendor-url", &uri, "--patch-mirror-url", &base];
    args.extend(api_args(&uri));
    let (code, env) = run_cli(&root, &args, &[]);
    assert_ne!(code, 0, "the fork is not taken over: {env:#}");
    assert!(
        env.to_string().contains("user-declared file reference"),
        "the fork is the project's own source: {env:#}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Pipfile.lock")).unwrap(),
        text,
        "the lock is left as it was"
    );
}

/// A hosted run through a patch mirror takes over an earlier `Pipfile.lock`
/// pin only under the mirror's base. One in the patch server's path shape
/// for the same release in another repository of the mirror's host is the
/// project's own source: the Pipenv rewriter refuses it
/// (`redirect_pipenv_refused`) and the lock is left as it was. Before, it
/// was taken for an earlier pin because it shared the grant's host.
#[tokio::test]
async fn pipenv_hosted_through_a_mirror_leaves_a_fork_on_its_host_alone() {
    let (_tmp, root) = project();
    stage_pipenv(&root);
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let mirror = MockServer::start().await;
    Mock::given(method("HEAD"))
        .and(path_regex(format!("^{MIRROR_PREFIX}/patch/pypi/")))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mirror)
        .await;
    let base = format!("{}{MIRROR_PREFIX}", mirror.uri());
    // Another patch uuid, so only the rewriter decides whether it is ours.
    let fork = hosted_url
        .replace(
            &server.uri(),
            &format!("{}/artifactory/pypi-local", mirror.uri()),
        )
        .replace(UUID, "6d4f2b3c-8e5a-4f7b-8c9d-2e3f4a5b6c7d");
    let lock = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    let mut doc: Value = serde_json::from_str(&lock).unwrap();
    let six = doc["default"]["six"].as_object_mut().unwrap();
    six.remove("version");
    six.insert("file".into(), Value::String(fork.clone()));
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(root.join("Pipfile.lock"), &text).unwrap();

    let uri = server.uri();
    let mut args = hosted_scan_args(&uri);
    args.extend(["--patch-mirror-url", &base]);
    let (_code, env) = run_cli(&root, &args, &[]);
    assert!(
        env["warnings"]
            .as_array()
            .is_some_and(|ws| ws.iter().any(|w| w["code"] == "redirect_pipenv_refused")),
        "the fork is a foreign source: {env:#}"
    );
    assert_eq!(hosted_pinned(&env), 0, "{env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("Pipfile.lock")).unwrap(),
        text,
        "the lock is left as it was"
    );
}

/// `pip lock -r requirements.txt -o pylock.toml` (pip 26.2.2) over
/// [`stage_pip_lock`]'s requirements.txt, byte for byte.
const PIP_LOCK: &str = r#"lock-version = "1.0"
created-by = "pip"

[[packages]]
name = "idna"
version = "3.7"

[[packages.wheels]]
name = "idna-3.7-py3-none-any.whl"
url = "https://files.pythonhosted.org/packages/e5/3e/741d8c82801c347547f8a2a06aa57dbb1992be9e948df2ea0eda2c8b79e8/idna-3.7-py3-none-any.whl"

[packages.wheels.hashes]
sha256 = "82fee1fc78add43492d3a1898bfa6d8a904cc97d8427f683ed8e798d07761aa0"

[[packages]]
name = "six"
version = "1.16.0"

[[packages.wheels]]
name = "six-1.16.0-py2.py3-none-any.whl"
url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl"

[packages.wheels.hashes]
sha256 = "8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254"
"#;

/// A `pip lock` project: the requirements.txt and the PEP 751 lock pip
/// wrote from it, both pinning six (and idna); returns its wiring files.
fn stage_pip_lock(root: &Path) -> &'static [&'static str] {
    std::fs::write(root.join("requirements.txt"), "idna==3.7\nsix==1.16.0\n").unwrap();
    std::fs::write(root.join("pylock.toml"), PIP_LOCK).unwrap();
    &["requirements.txt", "pylock.toml"]
}

/// #1758: a pip project installs from both `requirements.txt` and the
/// `pylock.toml` `pip lock` wrote from it. Vendored mode wires both to the
/// same wheel (as hosted mode pins both), `vendor --check` is green, and
/// the revert restores both files byte for byte. Before the fix only
/// pylock.toml was wired and requirements.txt was named as an unpatched
/// loser.
#[tokio::test]
async fn pip_lock_vendor_wires_requirements_with_the_pylock() {
    let (_tmp, root) = project();
    let files = stage_pip_lock(&root);
    let originals: Vec<(&str, Vec<u8>)> = files
        .iter()
        .map(|f| (*f, std::fs::read(root.join(f)).unwrap()))
        .collect();
    stage_manifest(&root);
    let needle = format!(".socket/vendor/pypi/{UUID}/");

    // The dry run previews the requirements wiring and writes nothing.
    let (code, env) = run_cli(&root, &["vendor", "--dry-run"], &[]);
    assert_eq!(code, 0, "{env:#}");
    let text = env.to_string();
    assert!(
        text.contains("pypi_requirements_sibling_wired")
            && !text.contains("pypi_multiple_lockfiles"),
        "{env:#}"
    );
    for (file, bytes) in &originals {
        assert_eq!(&std::fs::read(root.join(file)).unwrap(), bytes, "{file}");
    }

    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "{env:#}");
    for file in files {
        assert!(
            std::fs::read_to_string(root.join(file))
                .unwrap()
                .contains(&needle),
            "{file} is wired: {env:#}"
        );
    }
    assert!(
        !env.to_string().contains("pypi_multiple_lockfiles"),
        "requirements.txt is wired, not an unpatched loser: {env:#}"
    );

    let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
    assert_eq!(code, 0, "both install sources are wired: {env:#}");

    // Re-running is settled: nothing rewritten.
    let wired: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(root.join(f)).unwrap())
        .collect();
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "{env:#}");
    assert!(
        !env.to_string().contains("pypi_multiple_lockfiles"),
        "a settled re-run names no lockfile: {env:#}"
    );
    for (file, bytes) in files.iter().zip(&wired) {
        assert_eq!(&std::fs::read(root.join(file)).unwrap(), bytes, "{file}");
    }

    let (code, env) = run_cli(&root, &["vendor", "--revert"], &[]);
    assert_eq!(code, 0, "{env:#}");
    for (file, bytes) in &originals {
        assert_eq!(
            &std::fs::read(root.join(file)).unwrap(),
            bytes,
            "{file} is restored"
        );
    }
    assert!(!root.join(format!(".socket/vendor/pypi/{UUID}")).exists());
}

/// #1873: pip expands `${NAME}` on every requirements line where it runs,
/// so what `six==${SIXV}` installs is unknowable to vendor. Beside a `pip
/// lock` pylock.toml, vendor refuses it and writes nothing (it used to wire
/// only the lock, name requirements.txt an unpatched loser and exit 0),
/// whatever this process's environment holds. A pylock-only wiring the
/// templated line later contests fails `vendor --check`.
#[tokio::test]
async fn pip_lock_vendor_refuses_an_env_templated_requirements_pin() {
    const TEMPLATED: &str = "idna==3.7\nsix==${SP_E2E_1873_SIXV}\n";
    for env in [&[("SP_E2E_1873_SIXV", "1.16.0")][..], &[][..]] {
        let (_tmp, root) = project();
        stage_pip_lock(&root);
        std::fs::write(root.join("requirements.txt"), TEMPLATED).unwrap();
        stage_manifest(&root);
        let before = tree(&root);
        let (code, out) = run_cli(&root, &["vendor"], env);
        assert_ne!(code, 0, "{env:?}: {out:#}");
        assert!(
            out.to_string().contains("pypi_requirement_env_templated"),
            "{env:?}: {out:#}"
        );
        assert_eq!(tree(&root), before, "{env:?}: nothing written");
    }

    // A pylock-only wiring (vendored before six was named) is contested
    // once the templated line names six.
    let env = [("SP_E2E_1873_SIXV", "1.16.0")];
    let (_tmp, root) = project();
    stage_pip_lock(&root);
    std::fs::write(root.join("requirements.txt"), "idna==3.7\n").unwrap();
    stage_manifest(&root);
    let (code, out) = run_cli(&root, &["vendor"], &env);
    assert_eq!(code, 0, "{out:#}");
    let (code, out) = run_cli(&root, &["vendor", "--check"], &env);
    assert_eq!(code, 0, "{out:#}");
    std::fs::write(root.join("requirements.txt"), TEMPLATED).unwrap();
    let (code, out) = run_cli(&root, &["vendor", "--check"], &env);
    assert_eq!(code, 1, "pip may install six from PyPI: {out:#}");
    assert!(out.to_string().contains("contested"), "{out:#}");
}

/// #1851: requirements.txt pins six only through a `-r` include outside
/// the project root, beside the `pip lock` pylock.toml. `pip install -r
/// requirements.txt` installs that pin, and vendor can't edit the
/// include, so vendoring six refuses with `pypi_requirements_outside_root`
/// (as it does without the pylock) and writes nothing. Before the fix only
/// the pylock was wired and the run exited 0. A pylock already wired
/// beside such a pin (vendored before the fix, or a pin added later)
/// fails `vendor --check` as contested instead of passing.
#[tokio::test]
async fn pip_lock_beside_an_out_of_root_include_pin_refuses() {
    let (tmp, root) = project();
    // The include sits outside the project but inside its repository, so
    // vendor reads its pins: one outside the repository root is never read
    // (`pypi_requirements::tests::includes_outside_the_repository_are_never_read`).
    std::fs::create_dir(tmp.path().join(".git")).unwrap();
    stage_pip_lock(&root);
    let shared = tmp.path().join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("base.txt"), "six==1.16.0\n").unwrap();
    std::fs::write(
        root.join("requirements.txt"),
        "-r ../shared/base.txt\nidna==3.7\n",
    )
    .unwrap();
    stage_manifest(&root);

    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_ne!(code, 0, "{env:#}");
    assert!(
        env.to_string().contains("pypi_requirements_outside_root"),
        "{env:#}"
    );
    assert_eq!(
        std::fs::read(root.join("pylock.toml")).unwrap(),
        PIP_LOCK.as_bytes(),
        "the pylock is not wired: {env:#}"
    );
    assert_eq!(
        std::fs::read(root.join("requirements.txt")).unwrap(),
        b"-r ../shared/base.txt\nidna==3.7\n"
    );
    assert_eq!(
        std::fs::read(shared.join("base.txt")).unwrap(),
        b"six==1.16.0\n"
    );

    // The include pins another release: six is wired in the pylock only.
    std::fs::write(shared.join("base.txt"), "six==1.15.0\n").unwrap();
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "{env:#}");
    assert!(
        std::fs::read_to_string(root.join("pylock.toml"))
            .unwrap()
            .contains(&format!(".socket/vendor/pypi/{UUID}/")),
        "{env:#}"
    );
    let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
    assert_eq!(code, 0, "{env:#}");

    // Once the include pins the vendored release, pip installs the
    // upstream six again: the pylock wiring is contested.
    std::fs::write(shared.join("base.txt"), "six==1.16.0\n").unwrap();
    let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
    assert_ne!(code, 0, "the out-of-root pin contests the pylock: {env:#}");
    assert!(env.to_string().contains("contested"), "{env:#}");
}

/// #1758: a pylock vendored while requirements.txt did not pin six yet
/// (a project vendored before the fix wired only the pylock). Once the
/// file pins six==1.16.0, the next `vendor` wires it to the committed
/// wheel and records it in the ledger entry: `vendor --check` is green
/// and `vendor --revert` restores both files.
#[tokio::test]
async fn pip_lock_rerun_wires_a_requirements_pin_added_later() {
    let (_tmp, root) = project();
    stage_pip_lock(&root);
    std::fs::write(root.join("requirements.txt"), "idna==3.7\n").unwrap();
    stage_manifest(&root);
    let needle = format!(".socket/vendor/pypi/{UUID}/");
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("requirements.txt")).unwrap(),
        "idna==3.7\n",
        "{env:#}"
    );

    std::fs::write(root.join("requirements.txt"), "idna==3.7\nsix==1.16.0\n").unwrap();
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "{env:#}");
    assert!(
        env.to_string().contains("pypi_requirements_sibling_wired"),
        "{env:#}"
    );
    assert!(
        std::fs::read_to_string(root.join("requirements.txt"))
            .unwrap()
            .contains(&needle),
        "{env:#}"
    );
    let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
    assert_eq!(code, 0, "{env:#}");

    let (code, env) = run_cli(&root, &["vendor", "--revert"], &[]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(
        std::fs::read(root.join("requirements.txt")).unwrap(),
        b"idna==3.7\nsix==1.16.0\n",
        "{env:#}"
    );
    assert_eq!(
        std::fs::read(root.join("pylock.toml")).unwrap(),
        PIP_LOCK.as_bytes(),
        "{env:#}"
    );
}

/// #1794: the extras refusal guards a FRESH lock wiring only. A pylock
/// already wired to the vendored wheel (by a run before the extras pin
/// was added, or by a release before the refusal) re-runs in sync instead
/// of failing every later `vendor`, and the extras pin stays a named
/// loser as before.
#[tokio::test]
async fn pip_lock_rerun_keeps_a_wired_lock_beside_an_extras_pin() {
    let (_tmp, root) = project();
    stage_pip_lock(&root);
    std::fs::write(root.join("requirements.txt"), "idna==3.7\n").unwrap();
    stage_manifest(&root);
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "{env:#}");
    let wired = std::fs::read_to_string(root.join("pylock.toml")).unwrap();
    assert!(
        wired.contains(&format!(".socket/vendor/pypi/{UUID}/")),
        "{wired}"
    );

    std::fs::write(
        root.join("requirements.txt"),
        "idna==3.7\nsix[foo]==1.16.0\n",
    )
    .unwrap();
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "an in-sync lock is not refused: {env:#}");
    assert!(
        !env.to_string().contains("pypi_extras_unsupported"),
        "{env:#}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("pylock.toml")).unwrap(),
        wired
    );
    assert_eq!(
        std::fs::read_to_string(root.join("requirements.txt")).unwrap(),
        "idna==3.7\nsix[foo]==1.16.0\n"
    );
}

/// #1758: hosted mode pins six in both `requirements.txt` and the
/// `pip lock` pylock.toml. The hosted → vendored switch (plain `vendor`,
/// the eject, and `scan --mode vendored`) restores both files to their
/// registry entry and must then wire BOTH to the vendored wheel. Before
/// the fix only pylock.toml was wired, so `pip install -r
/// requirements.txt` went from patched to unpatched while the run exited
/// 0, and the run's own `vendor --check` failed on contested wiring.
#[tokio::test]
async fn pip_lock_hosted_to_vendored_keeps_the_requirements_patched() {
    let needle = format!(".socket/vendor/pypi/{UUID}/");
    for takeover in [false, true] {
        // A fresh mock per lane: the fixture server's project routes are
        // mounted per project root.
        let server = MockServer::start().await;
        let hosted_url = mount_hosted_api(&server, true).await;
        mount_patch_view(&server).await;
        let uri = server.uri();
        let switch: Vec<&str> = if takeover {
            vec![
                "scan",
                "--mode",
                "vendored",
                "--yes",
                "--api-url",
                &uri,
                "--org",
                ORG,
                "--api-token",
                "fake-token",
                "--patch-server-url",
                &uri,
                "--vendor-url",
                &uri,
            ]
        } else {
            let mut args = vec!["vendor", "--patch-server-url", &uri, "--vendor-url", &uri];
            args.extend(api_args(&uri));
            args
        };
        let (_tmp, root) = project();
        let files = stage_pip_lock(&root);
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "hosted scan: {env:#}");
        for file in files {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            assert!(
                text.contains(&hosted_url),
                "hosted mode pins {file}:\n{text}\n{env:#}"
            );
        }

        stage_manifest(&root);
        prebuilt_common::mount_project(&server, &root).await;
        let (code, env) = run_cli(&root, &switch, &[]);
        assert_eq!(code, 0, "{switch:?}: {env:#}");
        for file in files {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            assert!(
                text.contains(&needle) && !text.contains(&hosted_url),
                "{switch:?}: {file} is wired to the vendored wheel:\n{text}\n{env:#}"
            );
        }
        assert!(
            !env.to_string().contains("UNPATCHED")
                && !env.to_string().contains("retain their existing sources"),
            "{switch:?}: no install source is left unpatched: {env:#}"
        );

        let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
        assert_eq!(
            code, 0,
            "{switch:?}: both install sources are wired: {env:#}"
        );
    }
}

/// #1794: a `requirements.txt` pin with extras (`six[foo]==1.16.0`) can't
/// be written as a vendored wheel path line, so the pylock beside it can't
/// be vendored alone: the switch's upstream restore had just un-hosted the
/// requirements pin, and `pip install -r requirements.txt` would then go
/// from patched to unpatched. The switch refuses the purl with the
/// requirements wiring's own code, and the restore is rolled back, so both
/// files keep their hosted pin byte for byte. Before the fix both files
/// were un-hosted, only pylock.toml was wired, and the run exited 0.
#[tokio::test]
async fn pip_lock_hosted_to_vendored_refuses_an_extras_pin() {
    for takeover in [false, true] {
        let server = MockServer::start().await;
        let hosted_url = mount_hosted_api(&server, true).await;
        mount_patch_view(&server).await;
        let uri = server.uri();
        let switch: Vec<&str> = if takeover {
            vec![
                "scan",
                "--mode",
                "vendored",
                "--yes",
                "--api-url",
                &uri,
                "--org",
                ORG,
                "--api-token",
                "fake-token",
                "--patch-server-url",
                &uri,
                "--vendor-url",
                &uri,
            ]
        } else {
            let mut args = vec!["vendor", "--patch-server-url", &uri, "--vendor-url", &uri];
            args.extend(api_args(&uri));
            args
        };
        let (_tmp, root) = project();
        std::fs::write(
            root.join("requirements.txt"),
            "idna==3.7\nsix[foo]==1.16.0\n",
        )
        .unwrap();
        std::fs::write(root.join("pylock.toml"), PIP_LOCK).unwrap();
        let files = ["requirements.txt", "pylock.toml"];
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "hosted scan: {env:#}");
        let hosted: Vec<String> = files
            .iter()
            .map(|file| std::fs::read_to_string(root.join(file)).unwrap())
            .collect();
        for (file, text) in files.iter().zip(&hosted) {
            assert!(
                text.contains(&hosted_url),
                "hosted mode pins {file}:\n{text}\n{env:#}"
            );
        }

        stage_manifest(&root);
        prebuilt_common::mount_project(&server, &root).await;
        let (code, env) = run_cli(&root, &switch, &[]);
        assert_eq!(code, 1, "{switch:?}: the purl is refused: {env:#}");
        assert!(
            env.to_string().contains("pypi_extras_unsupported"),
            "{switch:?}: refused with the requirements wiring's code: {env:#}"
        );
        for (file, before) in files.iter().zip(&hosted) {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            assert_eq!(
                &text, before,
                "{switch:?}: {file} keeps its hosted pin byte for byte\n{env:#}"
            );
        }
        assert!(
            !root.join(".socket/vendor/pypi").exists(),
            "{switch:?}: nothing is vendored"
        );
    }
}

/// The `pipenv requirements > requirements.txt` export of [`stage_pipenv`]'s
/// lock: the file Docker / plain-pip installs read.
const PIPENV_EXPORT: &str = "-i https://pypi.org/simple\nsix==1.16.0 ; python_version >= '2.7' and python_version not in '3.0, 3.1, 3.2'\n";

/// #612: vendored mode in a Pipenv project with an exported
/// requirements.txt must keep that install path patched too, the way
/// hosted mode rewrites both files: `vendor` wires Pipfile.lock AND the
/// export's pin, `vendor --check` is green, and the revert restores both.
/// The same holds when the export is added after a first vendor (a re-run
/// wires it instead of answering `already_vendored`), and for the hosted
/// → vendored takeover, which used to turn the export's hosted pin back
/// into a plain PyPI pin.
#[tokio::test]
async fn pipenv_vendor_wires_the_exported_requirements_too() {
    let wheel_dir = format!(".socket/vendor/pypi/{UUID}/");
    let assert_both_vendored = |root: &Path, label: &str| {
        for f in ["Pipfile.lock", "requirements.txt"] {
            let text = std::fs::read_to_string(root.join(f)).unwrap();
            assert!(
                text.contains(&wheel_dir),
                "{label}: {f} is vendored:\n{text}"
            );
        }
        let (code, env) = run_cli(root, &["vendor", "--check"], &[]);
        assert_eq!(code, 0, "{label}: vendor --check is green: {env:#}");
    };
    let assert_reverts = |root: &Path, pipfile_lock: &str, label: &str| {
        let (code, env) = run_cli(root, &["vendor", "--revert"], &[]);
        assert_eq!(code, 0, "{label}: revert: {env:#}");
        assert_eq!(
            std::fs::read_to_string(root.join("requirements.txt")).unwrap(),
            PIPENV_EXPORT,
            "{label}: the export is restored byte for byte"
        );
        let lock = |t: &str| serde_json::from_str::<Value>(t).unwrap();
        assert_eq!(
            lock(&std::fs::read_to_string(root.join("Pipfile.lock")).unwrap()),
            lock(pipfile_lock),
            "{label}: Pipfile.lock is restored"
        );
        assert!(
            !root.join(&wheel_dir).exists(),
            "{label}: the wheel is reclaimed"
        );
    };

    // Fresh vendor.
    let (_tmp, root) = project();
    stage_pipenv(&root);
    let pristine = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    std::fs::write(root.join("requirements.txt"), PIPENV_EXPORT).unwrap();
    stage_manifest(&root);
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "vendor: {env:#}");
    assert!(
        !env.to_string().contains("UNPATCHED"),
        "no install path is left unpatched: {env:#}"
    );
    assert_both_vendored(&root, "fresh");
    assert_reverts(&root, &pristine, "fresh");

    // The export reached through an in-root `-r` include is wired too.
    let (_tmp, root) = project();
    let files = stage_pipenv(&root);
    std::fs::write(root.join("requirements.txt"), "-r req/base.txt\n").unwrap();
    std::fs::create_dir_all(root.join("req")).unwrap();
    std::fs::write(root.join("req/base.txt"), PIPENV_EXPORT).unwrap();
    vendor_project(&root, files);
    let base = std::fs::read_to_string(root.join("req/base.txt")).unwrap();
    assert!(
        base.contains(&wheel_dir),
        "the included export is vendored:\n{base}"
    );
    let (code, env) = run_cli(&root, &["vendor", "--check"], &[]);
    assert_eq!(code, 0, "include: vendor --check is green: {env:#}");
    let (code, env) = run_cli(&root, &["vendor", "--revert"], &[]);
    assert_eq!(code, 0, "include: revert: {env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("req/base.txt")).unwrap(),
        PIPENV_EXPORT
    );

    // The export appears after a first vendor: the re-run wires it.
    let (_tmp, root) = project();
    let files = stage_pipenv(&root);
    vendor_project(&root, files);
    std::fs::write(root.join("requirements.txt"), PIPENV_EXPORT).unwrap();
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_eq!(code, 0, "re-run: {env:#}");
    assert_both_vendored(&root, "re-run");
    assert_reverts(&root, &pristine, "re-run");

    // Hosted → vendored takeover keeps both files patched.
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;
    let uri = server.uri();
    let (_tmp, root) = project();
    stage_pipenv(&root);
    std::fs::write(root.join("requirements.txt"), PIPENV_EXPORT).unwrap();
    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(code, 0, "hosted scan: {env:#}");
    for f in ["Pipfile.lock", "requirements.txt"] {
        let text = std::fs::read_to_string(root.join(f)).unwrap();
        assert!(text.contains(&hosted_url), "hosted first: {f}:\n{text}");
    }
    stage_manifest(&root);
    prebuilt_common::mount_project(&server, &root).await;
    mount_patch_view(&server).await;
    let mut args = vec!["vendor", "--patch-server-url", uri.as_str()];
    args.extend(api_args(&uri));
    let (code, env) = run_cli(&root, &args, &[]);
    assert_eq!(code, 0, "takeover: {env:#}");
    assert_both_vendored(&root, "takeover");
}

const PDM_LOCK: &str = r#"# This file is @generated by PDM.
# It is not intended for manual editing.

[metadata]
groups = ["default"]
strategy = ["inherit_metadata"]
lock_version = "4.5.1"
content_hash = "sha256:68a0e962e677b7f765a49a6df99753b78d8a99dfe60e5694e6994dcc8efb44bc"

[[metadata.targets]]
requires_python = ">=3.9"

[[package]]
name = "six"
version = "1.16.0"
requires_python = ">=2.7, !=3.0.*, !=3.1.*, !=3.2.*"
summary = "Python 2 and 3 compatibility utilities"
groups = ["default"]
files = [
    {file = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:WHEEL_SHA"},
    {file = "six-1.16.0.tar.gz", hash = "sha256:SDIST_SHA"},
]
"#;

/// A PDM project; returns its wiring files.
fn stage_pdm(root: &Path) -> &'static [&'static str] {
    std::fs::write(
        root.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\"]\n\n[tool.pdm]\ndistribution = false\n",
    )
    .unwrap();
    std::fs::write(
        root.join("pdm.lock"),
        PDM_LOCK
            .replace("WHEEL_SHA", WHEEL_SHA)
            .replace("SDIST_SHA", SDIST_SHA),
    )
    .unwrap();
    &["pdm.lock"]
}

/// [`stage_uv`] with a sibling registry package: the hosted uv restore
/// reads the registry and artifact spelling off one.
fn stage_uv_with_sibling(root: &Path) -> &'static [&'static str] {
    let files = stage_uv(root);
    let lock = std::fs::read_to_string(root.join("uv.lock")).unwrap();
    let lock = lock.replace(
        "dependencies = [\n    { name = \"six\" },\n]\n\n[package.metadata]",
        "dependencies = [\n    { name = \"idna\" },\n    { name = \"six\" },\n]\n\n[package.metadata]",
    ) + &format!(
        "\n[[package]]\nname = \"idna\"\nversion = \"3.7\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n\
         sdist = {{ url = \"https://files.pythonhosted.org/packages/21/ed/f86a79a07470cb07819390452f178b3bef1d375f2ec021ecfc709fc7cf07/idna-3.7.tar.gz\", hash = \"sha256:{}\", size = 189575, upload-time = \"2024-04-11T03:34:43.276Z\" }}\n\
         wheels = [\n    {{ url = \"https://files.pythonhosted.org/packages/e5/3e/741d8c82801c347547f8a2a06aa57dbb1992be9e948df2ea0eda2c8b79e8/idna-3.7-py3-none-any.whl\", hash = \"sha256:{}\", size = 66836, upload-time = \"2024-04-11T03:34:41.447Z\" }},\n]\n",
        "a".repeat(64),
        "b".repeat(64)
    );
    std::fs::write(root.join("uv.lock"), lock).unwrap();
    files
}

/// PyPI's JSON API for six 1.16.0 (what a hosted restore re-derives the
/// registry entry from), at `<server>/pypi`.
async fn mount_pypi_json(server: &MockServer) {
    let file = |name: &str, sha: &str, size: u64, uploaded: &str, bucket: &str| {
        json!({
            "filename": name,
            "url": format!("https://files.pythonhosted.org/packages/{bucket}/{name}"),
            "digests": { "sha256": sha },
            "size": size,
            "upload_time_iso_8601": uploaded,
        })
    };
    Mock::given(method("GET"))
        .and(path("/pypi/six/1.16.0/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "urls": [
            file(WHEEL, WHEEL_SHA, 11053, "2021-05-05T14:18:17.237Z",
                 "d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11"),
            file("six-1.16.0.tar.gz", SDIST_SHA, 34041, "2021-05-05T14:18:18.379Z",
                 "71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e"),
        ]})))
        .mount(server)
        .await;
}

/// #477: PDM, uv and Pipenv keep an installed release whose version the
/// restored lock still pins (they reinstall a same-version package only
/// when the LOCKED candidate is a differing URL or file), so after an
/// unwind a plain `pdm sync` / `uv sync` / `pipenv sync` keeps the patched
/// build. #1953: so does `pip install -r requirements.txt`. Every unwind — hosted and vendored `rollback` and `remove`, and
/// `vendor --revert` — must name the reinstall that restores the upstream
/// bytes, and rollback's generic note must defer to it.
#[tokio::test]
async fn pypi_unwinds_name_the_reinstall_a_plain_sync_skips() {
    type Stage = fn(&Path) -> &'static [&'static str];
    let tools: [(&str, Stage, Stage, &str); 4] = [
        ("pdm", stage_pdm, stage_pdm, "`pdm sync --reinstall`"),
        // #1953: `pip install -r` keeps a same-version install too.
        (
            "pip",
            stage_requirements,
            stage_requirements,
            "`pip install -r requirements.txt`",
        ),
        (
            "pipenv",
            stage_pipenv,
            stage_pipenv,
            "`pipenv run pip uninstall -y six && pipenv sync`",
        ),
        (
            "uv",
            stage_uv_with_sibling,
            stage_uv,
            "`uv sync --reinstall-package six`",
        ),
    ];
    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    mount_pypi_json(&server).await;
    let uri = server.uri();
    let pypi = format!("{uri}/pypi");
    let env_vars = [("SOCKET_PYPI_JSON_API", pypi.as_str())];
    let rollback_note_defers = |env: &Value| {
        env["warnings"].as_array().is_some_and(|ws| {
            ws.iter().any(|w| {
                w["code"] == "reinstall_required"
                    && w["detail"]
                        .as_str()
                        .is_some_and(|d| d.contains("pypi_reinstall_required"))
            })
        })
    };
    for (tool, hosted_stage, stage, needle) in tools {
        // Hosted pins.
        for unwind in [vec!["rollback", "--yes"], vec!["remove", PURL, "--yes"]] {
            let (_tmp, root) = project();
            hosted_stage(&root);
            let (code, env) = hosted_scan(&root, &server);
            assert_eq!(code, 0, "{tool}: hosted scan: {env:#}");
            assert_eq!(hosted_pinned(&env), 1, "{tool}: {env:#}");
            let mut args = unwind.clone();
            args.extend(["--patch-server-url", uri.as_str()]);
            let (code, env) = run_cli(&root, &args, &env_vars);
            assert_eq!(code, 0, "{tool} hosted {unwind:?}: {env:#}");
            let text = env.to_string();
            assert!(
                text.contains("redirect_pypi_reinstall_required") && text.contains(needle),
                "{tool} hosted {unwind:?} names {needle}: {env:#}"
            );
            if unwind[0] == "rollback" {
                assert!(rollback_note_defers(&env), "{tool}: {env:#}");
            }
        }
        // Vendored entries.
        for unwind in [
            vec!["rollback", "--yes"],
            vec!["remove", PURL, "--yes"],
            vec!["vendor", "--revert"],
        ] {
            let (_tmp, root) = project();
            let files = stage(&root);
            vendor_project(&root, files);
            let (code, env) = run_cli(&root, &unwind, &[]);
            assert_eq!(code, 0, "{tool} vendored {unwind:?}: {env:#}");
            let text = env.to_string();
            assert!(
                text.contains("vendor_pypi_reinstall_required") && text.contains(needle),
                "{tool} vendored {unwind:?} names {needle}: {env:#}"
            );
            if unwind[0] == "rollback" {
                assert!(rollback_note_defers(&env), "{tool}: {env:#}");
            }
        }
    }
    // `scan --prune` of a vendored entry whose patch left the manifest
    // (the package stays locked) names the reinstall too.
    let empty = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [], "canAccessPaidPatches": false,
        })))
        .mount(&empty)
        .await;
    let empty_uri = empty.uri();
    for (tool, _, stage, needle) in tools {
        let (_tmp, root) = project();
        let files = stage(&root);
        vendor_project(&root, files);
        std::fs::write(root.join(".socket/manifest.json"), "{\"patches\":{}}").unwrap();
        let (code, env) = run_cli(
            &root,
            &[
                "scan",
                "--mode",
                "vendored",
                "--prune",
                "--yes",
                "--api-url",
                &empty_uri,
                "--org",
                ORG,
                "--api-token",
                "fake-token",
            ],
            &[],
        );
        assert_eq!(code, 0, "{tool} prune: {env:#}");
        let text = env.to_string();
        assert!(
            text.contains("vendor_pypi_reinstall_required") && text.contains(needle),
            "{tool} prune names {needle}: {env:#}"
        );
    }
    // Control: Poetry reinstalls on a source change, so a Poetry unwind
    // keeps the generic note alone.
    let (_tmp, root) = project();
    let files = stage_poetry(&root);
    vendor_project(&root, files);
    let (code, env) = run_cli(&root, &["rollback", "--yes"], &[]);
    assert_eq!(code, 0, "poetry vendored rollback: {env:#}");
    assert!(
        !env.to_string().contains("pypi_reinstall_required"),
        "{env:#}"
    );
}

// ── #479: a Hatch-derived pylock.toml ────────────────────────────────────

/// The pylock `hatch lock` writes for a locked environment (uv locker),
/// pinning six from PyPI.
const HATCH_PYLOCK: &str = "lock-version = \"1.0\"\ncreated-by = \"uv\"\nrequires-python = \">=3.9\"\n\n[[packages]]\nname = \"six\"\nversion = \"1.16.0\"\nindex = \"https://pypi.org/simple\"\nsdist = { url = \"https://files.pythonhosted.org/packages/71/39/six-1.16.0.tar.gz\", upload-time = 2021-05-05T14:18:18Z, size = 34041, hashes = { sha256 = \"SDIST_SHA\" } }\nwheels = [{ url = \"https://files.pythonhosted.org/packages/d9/5a/six-1.16.0-py2.py3-none-any.whl\", upload-time = 2021-05-05T14:18:17Z, size = 11053, hashes = { sha256 = \"WHEEL_SHA\" } }]\n";

const HATCH_LOCKED_PYPROJECT: &str = "[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n\n[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\"]\n\n[tool.hatch.envs.default]\nlocked = true\ninstaller = \"uv\"\n";

/// #479: Hatch 1.17+ derives `pylock.toml` from pyproject for a locked
/// environment and regenerates it on the next sync, so a scan that rewrote
/// only the lock (success, no warning) never patched a Hatch environment.
/// Hosted must wire pyproject too (with a warning to re-lock); vendored must route to the Hatch lane,
/// whose uv-installer refusal applies, and write nothing.
#[tokio::test]
async fn hatch_locked_env_pylock_wires_pyproject() {
    let pylock = HATCH_PYLOCK
        .replace("SDIST_SHA", SDIST_SHA)
        .replace("WHEEL_SHA", WHEEL_SHA);
    let server = MockServer::start().await;
    let hosted_url = mount_hosted_api(&server, true).await;

    let (_tmp, root) = project();
    std::fs::write(root.join("pyproject.toml"), HATCH_LOCKED_PYPROJECT).unwrap();
    std::fs::write(root.join("pylock.toml"), &pylock).unwrap();
    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(code, 0, "hosted: {env:#}");
    assert_eq!(hosted_pinned(&env), 1, "{env:#}");
    let pyproject = std::fs::read_to_string(root.join("pyproject.toml")).unwrap();
    assert!(
        pyproject.contains(&format!("six @ {hosted_url}")),
        "pyproject is wired:\n{pyproject}"
    );
    let lock = std::fs::read_to_string(root.join("pylock.toml")).unwrap();
    assert!(
        lock.contains(&hosted_url),
        "the lock stays consistent with pyproject until Hatch regenerates it:\n{lock}"
    );
    assert!(
        env.to_string().contains("redirect_hatch_lock_regenerated"),
        "{env:#}"
    );
    let (_tmp, root) = project();
    std::fs::write(root.join("pyproject.toml"), HATCH_LOCKED_PYPROJECT).unwrap();
    std::fs::write(root.join("pylock.toml"), &pylock).unwrap();
    stage_manifest(&root);
    let (code, env) = run_cli(&root, &["vendor"], &[]);
    assert_ne!(code, 0, "vendored: {env:#}");
    assert!(env.to_string().contains("pip installer"), "{env:#}");
    assert_eq!(
        std::fs::read_to_string(root.join("pyproject.toml")).unwrap(),
        HATCH_LOCKED_PYPROJECT
    );
    assert_eq!(
        std::fs::read_to_string(root.join("pylock.toml")).unwrap(),
        pylock
    );
}

// ── #604: PEP 440-equivalent lock-only pins ──────────────────────────────

/// #604: on a fresh checkout (no venv), `six==1.16` (or `==1.16.0.0`,
/// `==01.16.0`) is the release the patch API keys as `six@1.16.0`. Hosted
/// mode must find the patch and rewrite the pin, as it does when a venv
/// holds six 1.16.0, and report the package as not installed.
#[tokio::test]
async fn lock_only_pep440_equivalent_pin_is_patched() {
    use wiremock::matchers::body_string_contains;
    for pin in ["1.16", "1.16.0.0", "01.16.0"] {
        let server = MockServer::start().await;
        // The API matches purls exactly: only `@1.16.0` has the patch.
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .and(body_string_contains(PURL))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "packages": [{ "purl": PURL, "patches": [{
                    "uuid": UUID, "purl": PURL, "tier": "free", "cveIds": [], "ghsaIds": [],
                    "severity": "high", "title": "pep440 fixture"
                }]}],
                "canAccessPaidPatches": false,
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "packages": [], "canAccessPaidPatches": false,
            })))
            .with_priority(2)
            .mount(&server)
            .await;
        let hosted_url = mount_hosted_api(&server, true).await;
        let (_tmp, root) = project();
        std::fs::write(
            root.join("requirements.txt"),
            format!("idna==3.7\nsix=={pin}\n"),
        )
        .unwrap();
        let (code, env) = hosted_scan(&root, &server);
        assert_eq!(code, 0, "{pin}: {env:#}");
        assert_eq!(hosted_pinned(&env), 1, "{pin}: {env:#}");
        assert_eq!(env["packages"][0]["purl"], PURL, "{pin}: {env:#}");
        assert_eq!(env["packages"][0]["notInstalled"], true, "{pin}: {env:#}");
        let requirements = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
        assert!(
            requirements.contains(&format!("six @ {hosted_url}")),
            "{pin}: the pin is rewritten:\n{requirements}"
        );
    }
}

/// `get <GHSA> --mode hosted` narrows an advisory's patches to the
/// releases the project holds, which on a fresh checkout are the ones its
/// lock pins. `six==1.16` pins the `six@1.16.0` the advisory's patch is
/// for, so the pin is rewritten, as `scan --mode hosted` rewrites it
/// (#604), and not skipped as a version that is not installed here
/// (#2866). A pin of another release is still narrowed out.
#[tokio::test]
async fn get_by_advisory_patches_a_lock_only_pep440_equivalent_pin() {
    const GHSA: &str = "GHSA-vh95-rmgr-6w4m";
    for (pin, held) in [
        ("1.16.0", true),
        ("1.16", true),
        ("1.16.0.0", true),
        ("01.16.0", true),
        ("1.15.0", false),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/{ORG}/patches/by-ghsa/{GHSA}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "patches": [{
                    "uuid": UUID, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
                    "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}
                }],
                "canAccessPaidPatches": false,
            })))
            .mount(&server)
            .await;
        let hosted_url = mount_hosted_api(&server, true).await;
        let (_tmp, root) = project();
        let pinned = format!("idna==3.7\nsix=={pin}\n");
        std::fs::write(root.join("requirements.txt"), &pinned).unwrap();
        let uri = server.uri();
        let mut args = vec!["get", GHSA, "--mode", "hosted", "--yes"];
        args.extend(api_args(&uri));
        args.extend(["--patch-server-url", &uri]);
        let (code, env) = run_cli(&root, &args, &[]);
        assert_eq!(code, 0, "{pin}: {env:#}");
        let requirements = std::fs::read_to_string(root.join("requirements.txt")).unwrap();
        if held {
            assert_eq!(env["status"], "success", "{pin}: {env:#}");
            assert!(
                requirements.contains(&format!("six @ {hosted_url}")),
                "{pin}: the pin is rewritten:\n{requirements}\n{env:#}"
            );
        } else {
            assert_eq!(env["status"], "notInstalled", "{pin}: {env:#}");
            assert_eq!(requirements, pinned, "{pin}: another release is left alone");
        }
    }
}

// ── #1138: a uv workspace member ─────────────────────────────────────────

/// A uv workspace (root `pyproject.toml` with `[tool.uv.workspace]` and its
/// `uv.lock`) whose member `packages/a` carries `member`'s Hatch
/// configuration; `six` 1.16.0 is installed in the run's venv. Returns the
/// member directory.
fn stage_uv_workspace_member(ws: &Path, member: &[(&str, &str)]) -> std::path::PathBuf {
    std::fs::write(
        ws.join("pyproject.toml"),
        "[project]\nname = \"root\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"a\"]\n\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n\n[tool.uv.sources]\na = { workspace = true }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("uv.lock"),
        "version = 1\nrequires-python = \">=3.9\"\n\n[manifest]\nmembers = [\"a\", \"root\"]\n",
    )
    .unwrap();
    let dir = ws.join("packages/a");
    for (rel, text) in member {
        let path = dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    // The workspace root's `.venv`, the env uv syncs a member into and the
    // one a run from the member reads (#2308), holds six 1.16.0.
    let site = ws.join(".venv").join(if cfg!(windows) {
        "Lib/site-packages"
    } else {
        "lib/python3.11/site-packages"
    });
    let dist_info = site.join("six-1.16.0.dist-info");
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.1\nName: six\nVersion: 1.16.0\n",
    )
    .unwrap();
    std::fs::write(site.join("six.py"), ORIG).unwrap();
    dir
}

/// Every file under `root` outside `.socket/` and the test venv (relative
/// path → bytes).
fn tree(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if path
                .components()
                .any(|c| c.as_os_str() == ".socket" || c.as_os_str() == "empty-venv")
            {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

/// #1138: a scan from a uv workspace member whose own files are Hatch-shaped
/// (the hatchling backend `uv init --package` scaffolds before uv 0.8, or a
/// `hatch.toml`) used to rewrite the member as a lockless Hatch project in
/// both modes, exit 0 `success`, while the root `uv.lock` went stale and
/// `uv sync --frozen` installed the unpatched release. Both modes must fail
/// closed, name the workspace root and write nothing.
#[tokio::test]
async fn uv_workspace_hatch_member_is_refused_in_both_modes() {
    const HATCHLING: &str = "[project]\nname = \"a\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\"]\n\n[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n";
    const PLAIN: &str = "[project]\nname = \"a\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\"]\n";
    for member in [
        &[("pyproject.toml", HATCHLING)][..],
        &[
            ("pyproject.toml", PLAIN),
            ("hatch.toml", "[envs.default]\n"),
        ][..],
    ] {
        let (_tmp, ws) = project();
        let dir = stage_uv_workspace_member(&ws, member);
        let before = tree(&ws);

        let server = MockServer::start().await;
        mount_hosted_api(&server, true).await;
        let (code, env) = hosted_scan(&dir, &server);
        assert_eq!(code, 1, "hosted: {env:#}");
        assert_eq!(
            env["error"]["code"], "redirect_workspace_lockfile_elsewhere",
            "hosted: {env:#}"
        );
        let message = env["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("uv workspace"), "{message}");
        assert_eq!(tree(&ws), before, "hosted wrote nothing");

        stage_manifest(&dir);
        let (code, env) = run_cli(&dir, &["vendor"], &[]);
        assert_ne!(code, 0, "vendored: {env:#}");
        assert!(
            env.to_string().contains("pypi_uv_workspace_unsupported"),
            "vendored: {env:#}"
        );
        assert_eq!(tree(&ws), before, "vendored wrote nothing");
    }
}

/// #1184: a vendored Pipenv project whose `pipenv requirements >
/// requirements.txt` export (made after vendoring) still installs from the
/// vendored wheel. Every unwind restores Pipfile.lock and keeps the wheel
/// and ledger entry while that export references it — correct — but must
/// say so: no "lockfile wiring drifted" wording, no "re-run `scan --mode
/// vendored` to normalize" remedy (that loops), and a remedy naming the
/// file to re-export. Once the export is pointed back at the registry, the
/// same unwind finishes.
#[tokio::test]
async fn pipenv_residual_export_keep_is_not_reported_as_drift() {
    let wheel_dir = format!(".socket/vendor/pypi/{UUID}");
    let export = format!(
        "-i https://pypi.org/simple\n./{wheel_dir}/{WHEEL} ; python_version >= '2.7' and python_version not in '3.0, 3.1, 3.2'\n"
    );
    let no_drift = |label: &str, text: &str| {
        for bad in ["drift", "normalize"] {
            assert!(
                !text.contains(bad),
                "{label}: a residual-reference keep is not drift ({bad:?}):\n{text}"
            );
        }
        assert!(
            text.contains("vendor_revert_residual_reference") || text.contains("requirements.txt"),
            "{label}: the keep names the referencing file:\n{text}"
        );
        assert!(
            text.contains("re-export"),
            "{label}: the remedy is to re-export the file:\n{text}"
        );
    };
    for unwind in [
        vec!["remove", PURL, "--yes"],
        vec!["rollback", "--yes"],
        vec!["vendor", "--revert"],
    ] {
        let (_tmp, root) = project();
        let files = stage_pipenv(&root);
        let pristine = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
        vendor_project(&root, files);
        std::fs::write(root.join("requirements.txt"), &export).unwrap();

        let (code, env) = run_cli(&root, &unwind, &[]);
        let label = format!("{unwind:?}");
        no_drift(&label, &env.to_string());
        if unwind[0] == "remove" {
            assert_eq!(code, 1, "{label}: the removal is not finished: {env:#}");
            let (code, _stdout, stderr) = run_raw(&root, &unwind, &[]);
            assert_eq!(code, 1, "{label} (human): {stderr}");
            no_drift(&format!("{label} (human)"), &stderr);
        }
        let lock = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        assert_eq!(
            lock(&std::fs::read_to_string(root.join("Pipfile.lock")).unwrap()),
            lock(&pristine),
            "{label}: Pipfile.lock is restored"
        );
        assert!(
            root.join(&wheel_dir).exists(),
            "{label}: the wheel the export installs from is kept"
        );

        // The prescribed fix: re-export from the restored lock.
        std::fs::write(
            root.join("requirements.txt"),
            "-i https://pypi.org/simple\nsix==1.16.0\n",
        )
        .unwrap();
        let (code, env) = run_cli(&root, &unwind, &[]);
        assert_eq!(code, 0, "{label} after the re-export: {env:#}");
        assert!(
            !root.join(&wheel_dir).exists(),
            "{label}: the wheel is reclaimed once nothing references it"
        );
    }
}

/// #1184, the hosted takeover lane: the same export keeps the vendored
/// wheel, so the takeover refuses (the package stays vendored and patched)
/// and must name the export, not "wiring edited since vendoring" with a
/// `vendor --revert` remedy that leaves the project unpatched.
#[tokio::test]
async fn pipenv_residual_export_takeover_refusal_names_the_export() {
    let (_tmp, root) = project();
    let files = stage_pipenv(&root);
    vendor_project(&root, files);
    std::fs::write(
        root.join("requirements.txt"),
        format!("-i https://pypi.org/simple\n./.socket/vendor/pypi/{UUID}/{WHEEL}\n"),
    )
    .unwrap();
    let vendored = std::fs::read_to_string(root.join("Pipfile.lock")).unwrap();
    let server = MockServer::start().await;
    mount_hosted_api(&server, true).await;
    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(hosted_pinned(&env), 0, "{env:#}");
    let detail = env["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["code"] == "redirect_vendored_revert_failed")
        .and_then(|w| w["detail"].as_str())
        .unwrap_or_else(|| panic!("the takeover is refused: {env:#}"))
        .to_string();
    assert!(
        detail.contains("requirements.txt")
            && detail.contains("`six==1.16.0`")
            && detail.contains("re-export")
            && !detail.contains("edited since vendoring")
            && !detail.contains("vendor --revert"),
        "{detail}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Pipfile.lock")).unwrap(),
        vendored,
        "the package stays vendored"
    );

    // The prescribed order converges: pin the file by hand, then the
    // hosted scan takes the package over.
    std::fs::write(
        root.join("requirements.txt"),
        "-i https://pypi.org/simple\nsix==1.16.0\n",
    )
    .unwrap();
    let (code, env) = hosted_scan(&root, &server);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(hosted_pinned(&env), 1, "{env:#}");
    assert!(
        !root.join(format!(".socket/vendor/pypi/{UUID}")).exists(),
        "the takeover reclaims the vendored wheel: {env:#}"
    );
}

/// The checkout directory names #547 reproduced. Hatch expands `{root:uri}`
/// with hatchling's `path_to_uri`, which escapes only spaces, so pip reads
/// `%XX` as an escape, `#` as a fragment, `?` as a query, and the PEP 508
/// parser rejects `;`. (`?` cannot be a Windows file name.)
fn unsafe_hatch_roots() -> Vec<&'static str> {
    let mut names = vec!["app_feature%2Fsix-patch", "p%20q", "a#b", "semi;colon"];
    if cfg!(unix) {
        names.push("q?x");
    }
    names
}

/// #547: vendoring a Hatch project whose checkout path contains a character
/// Hatch's `{root:uri}` leaves unescaped is refused before anything is
/// written, so the scan no longer reports success for wiring no Hatch env
/// can install. Paths Hatch does expand correctly (`@`, `'`, a space) still
/// vendor.
#[tokio::test]
async fn hatch_vendored_refuses_a_root_hatch_cannot_expand() {
    for name in unsafe_hatch_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join(name);
        std::fs::create_dir_all(&root).unwrap();
        let files = stage_hatch(&root);
        let original = std::fs::read_to_string(root.join(files[0])).unwrap();
        stage_manifest(&root);
        let (code, env) = run_cli(&root, &["vendor"], &[]);
        assert_eq!(code, 1, "{name}: {env:#}");
        let rendered = env.to_string();
        assert!(
            rendered.contains("pypi_hatch_unsupported") && rendered.contains("{root:uri}"),
            "{name}: the root-path guard is the reported refusal: {env:#}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join(files[0])).unwrap(),
            original,
            "{name}: pyproject.toml untouched"
        );
        assert!(
            !root.join(".socket/vendor/state.json").exists(),
            "{name}: nothing recorded"
        );
    }
    for name in ["at@sign", "quo'te", "sp ace"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join(name);
        std::fs::create_dir_all(&root).unwrap();
        let files = stage_hatch(&root);
        vendor_project(&root, files);
    }
}

/// #547: a vendored Hatch checkout moved to a path Hatch cannot expand
/// (a Jenkins multibranch workspace such as `app_feature%2Fsix-patch`)
/// fails the next `vendor` run instead of passing it as in sync, and the
/// committed wiring is left as it was.
#[tokio::test]
async fn hatch_vendored_rerun_refuses_after_relocation_to_unsafe_root() {
    let (tmp, root) = project();
    let files = stage_hatch(&root);
    vendor_project(&root, files);
    let wired = std::fs::read_to_string(root.join(files[0])).unwrap();
    let moved = tmp.path().join("app_feature%2Fsix-patch");
    std::fs::rename(&root, &moved).unwrap();
    let (code, env) = run_cli(&moved, &["vendor"], &[]);
    assert_eq!(code, 1, "{env:#}");
    assert!(
        env.to_string().contains("pypi_hatch_unsupported"),
        "{env:#}"
    );
    assert_eq!(
        std::fs::read_to_string(moved.join(files[0])).unwrap(),
        wired
    );
}

/// #638: a pip project whose venv holds a patched package but which has no
/// root requirements.txt or Python lock (its pins live in
/// requirements-dev.txt or requirements/base.txt, it has no requirements
/// file at all, or it is a uv project whose uv.lock is not committed). The
/// hosted `--json` envelope used to carry no warning at all; it now says
/// `redirect_pypi_no_lockfile` once, beside the per-purl
/// `redirect_unconfirmed` row, and writes nothing. The exit code stays 0
/// (the hosted exit policy is #704).
#[tokio::test]
async fn hosted_scan_without_a_python_lock_warns_no_lockfile() {
    let pins = "six==1.16.0\nidna==3.7\n";
    let project_toml = "[project]\nname = \"app\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\", \"idna==3.7\"]\n";
    for (layout, files) in [
        ("requirements-dev.txt", vec![("requirements-dev.txt", pins)]),
        (
            "requirements/base.txt",
            vec![("requirements/base.txt", pins)],
        ),
        ("no requirements file", vec![]),
        (
            "pyproject.toml without uv.lock",
            vec![("pyproject.toml", project_toml)],
        ),
    ] {
        let (_tmp, root) = project();
        for (rel, text) in &files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let venv = root.join("../installed-venv");
        venv_installed_from_patch_a(&venv);
        let before = tree(&root);

        let server = MockServer::start().await;
        mount_hosted_api(&server, true).await;
        let uri = server.uri();
        let (code, env) = run_cli(
            &root,
            &hosted_scan_args(&uri),
            &[("VIRTUAL_ENV", venv.to_str().unwrap())],
        );
        assert_eq!(code, 0, "{layout}: {env:#}");
        assert_eq!(hosted_pinned(&env), 0, "{layout}: {env:#}");
        let skipped = hosted_skipped(&env);
        assert!(
            skipped
                .iter()
                .any(|row| row["purl"] == PURL && row["reason"] == "redirect_unconfirmed"),
            "{layout}: {env:#}"
        );
        let warnings: Vec<&Value> = env["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|w| w["code"] == "redirect_pypi_no_lockfile")
            .collect();
        assert_eq!(warnings.len(), 1, "{layout}: {env:#}");
        let detail = warnings[0]["detail"].as_str().unwrap();
        assert!(
            detail.contains("requirements.txt") && detail.contains("uv.lock"),
            "{layout}: {detail}"
        );
        assert_eq!(tree(&root), before, "{layout}: hosted wrote nothing");
    }
}
