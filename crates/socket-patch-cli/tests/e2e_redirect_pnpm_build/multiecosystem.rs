//! Real multi-ecosystem installs. Cargo and Python have independent native
//! locks. No Socket service is contacted. All three public dependencies are
//! installed by pnpm and the CLI runs against a local patch server.

use super::{cache_env, corepack_command, fs_tree, hermetic, run_socket_env, socket_bin};
use crate::vex_e2e_common::{assert_attested, git_sha256, patch_view, run_vex, Marker, VexRun};
use base64::Engine as _;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

#[path = "../hosted_memory_common/mod.rs"]
mod api;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "../vex_e2e_common/uv.rs"]
mod python;

const CRATE: &str = "pkg:cargo/itoa@1.0.15";
const CRATE_UUID: &str = "351ace7f-179e-41de-b43b-d9b369507afa";
const CRATE_DIR: &str = ".pnpm/crates/crates-io/itoa-1.0.15";
const SIX: &str = "pkg:pypi/six@1.16.0";
const MARKER: &[u8] = b"\n/// Test marker.\npub fn socket_marker() -> bool { true }\n";
const MAIN: &str = "fn main() { assert!(itoa::socket_marker()); }\n";

fn check(cmd: &mut Command) -> String {
    let output = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        output.status.success(),
        "{cmd:?}\n{}",
        python::dump(&output)
    );
    String::from_utf8(output.stdout).unwrap()
}

const PACKAGE_JSON: &str = r#"{"name":"mixed","private":true,"dependencies":{"left-pad":"1.3.0"}}"#;

fn project(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    for (file, text) in [
        ("pnpm-workspace.yaml", "cargo:\n  enabled: true\npython:\n  enabled: true\n"),
        ("package.json", PACKAGE_JSON),
        ("Cargo.toml", "[package]\nname = \"mixed\"\nversion = \"1.0.0\"\nedition = \"2021\"\n[dependencies]\nitoa = \"=1.0.15\"\n"),
        ("src/main.rs", "fn main() { println!(\"{}\", itoa::Buffer::new().format(42)); }\n"),
        ("pyproject.toml", "[project]\nname = \"mixed\"\nversion = \"1.0.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"six==1.16.0\"]\n"),
    ] {
        fs::write(root.join(file), text).unwrap();
    }
}

fn install(root: &Path, pm: &str, args: &[&str]) {
    let store = root.parent().unwrap().join("store");
    let arg = format!("--store-dir={}", store.display());
    let mut command = corepack_command(root, pm, &["install", &arg], true);
    check(
        command
            .args(args)
            .env("CARGO_HOME", root.join(".test-cargo")),
    );
}

fn site(root: &Path) -> PathBuf {
    python::site_packages(&root.join(".venv")).expect("pnpm installed six")
}

fn installed_python(root: &Path, patched: bool) {
    let python = if cfg!(windows) {
        ".venv/Scripts/python.exe"
    } else {
        ".venv/bin/python"
    };
    let out = check(Command::new(root.join(python)).current_dir(root).args([
        "-I",
        "-c",
        "import six; print(getattr(six, 'SOCKET_PATCHED', 0))",
    ]));
    assert_eq!(out.trim(), if patched { "1" } else { "0" });
}

fn installed(root: &Path, patched: bool) {
    installed_python(root, patched);
    let mut cargo = hermetic::tool_command("cargo");
    cache_env::isolate(&mut cargo);
    check(
        cargo
            .current_dir(root)
            .env("CARGO_HOME", root.join(".test-cargo"))
            .env("CARGO_TARGET_DIR", root.join("target"))
            .args(["run", "--offline", "--locked", "--quiet"]),
    );
}

fn agent_scan(root: &Path, neighbor: &Path) -> Value {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(MockServer::start());
    let mut grants = Vec::new();
    for (purl, uuid, dir, file, patch) in [
        (
            CRATE,
            CRATE_UUID,
            root.join(CRATE_DIR),
            "src/lib.rs",
            MARKER,
        ),
        (
            SIX,
            python::HOSTED_UUID,
            site(root),
            "six.py",
            python::PATCH_SUFFIX.as_bytes(),
        ),
    ] {
        let original = fs::read(dir.join(file)).unwrap();
        let patched = [original.as_slice(), patch].concat();
        let mut view = patch_view(
            uuid,
            purl,
            &[(file, &git_sha256(&patched))],
            &[(python::GHSA, &[python::CVE])],
        );
        let row = &mut view["files"][file];
        let b64 = base64::engine::general_purpose::STANDARD;
        row["beforeHash"] = git_sha256(&original).into();
        row["beforeBlobContent"] = b64.encode(original).into();
        row["blobContent"] = b64.encode(patched).into();
        let mock = Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/{}/patches/view/{uuid}", api::ORG)))
            .respond_with(ResponseTemplate::new(200).set_body_json(view))
            .with_priority(1);
        rt.block_on(mock.mount(&server));
        grants.push(api::Patch {
            purl: purl.into(),
            uuid: uuid.into(),
            reference: Value::Null,
        });
    }
    // Only patches for PURLs actually discovered by this scan are returned.
    rt.block_on(api::mount_api(&server, &grants));
    let uri = server.uri();
    let args = [
        "scan",
        "--mode=agent",
        "--ecosystems=cargo,pypi",
        "--api-url",
        &uri,
        "--api-token",
        "fake-token",
        "--org",
        api::ORG,
        "--yes",
        "--json",
    ];
    let link = root.join(CRATE_DIR);
    let target = fs::read_link(&link).unwrap();
    // A shell activated for the other project must not send this scan
    // into that project's pnpm generation.
    let active = neighbor.join(".venv");
    let env = [("VIRTUAL_ENV".into(), active.to_str().unwrap().into())];
    run_env(root, &[&args[..], &["--dry-run"]].concat(), &env);
    assert_eq!(fs::read_link(&link).unwrap(), target);
    run_env(root, &args, &env)
}

fn stage_vendor(root: &Path) {
    let original = fs::read(root.join(CRATE_DIR).join("src/lib.rs")).unwrap();
    let patched = [original.as_slice(), MARKER].concat();
    stage_patch(root, CRATE_UUID, CRATE, "src/lib.rs", &original, &patched);
}

fn stage_patch(root: &Path, uuid: &str, purl: &str, file: &str, original: &[u8], patched: &[u8]) {
    let socket = root.join(".socket");
    fs::create_dir_all(socket.join("blobs")).unwrap();
    for data in [original, patched] {
        fs::write(socket.join("blobs").join(git_sha256(data)), data).unwrap();
    }
    let mut record = patch_view(
        uuid,
        purl,
        &[(file, &git_sha256(patched))],
        &[(python::GHSA, &[python::CVE])],
    );
    record["files"][file]["beforeHash"] = git_sha256(original).into();
    record["exportedAt"] = "2026-01-01T00:00:00Z".into();
    fs::write(
        socket.join("manifest.json"),
        json!({"patches":{purl:record}}).to_string(),
    )
    .unwrap();
}

fn run(root: &Path, args: &[&str]) -> Value {
    run_env(root, args, &[])
}

fn run_env(root: &Path, args: &[&str], extra: &[(String, String)]) -> Value {
    let (code, stdout, stderr) = run_socket_env(root, args, extra);
    assert_eq!(code, 0, "{args:?}\n{stdout}\n{stderr}");
    let env: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    env
}

fn agent(root: &Path, neighbor: &Path, pm: &str) {
    let link = root.join(CRATE_DIR);
    let target = fs::read_link(&link).unwrap();
    let original = link.canonicalize().unwrap();
    assert_eq!(original, neighbor.join(CRATE_DIR).canonicalize().unwrap());
    let files = ["src/lib.rs", ".cargo-checksum.json"];
    let pristine = python::snapshot(&original, &files);
    let main = fs::read(root.join("src/main.rs")).unwrap();
    let out = agent_scan(root, neighbor);
    assert_eq!(out["summary"]["applied"], 2, "{out:#}");
    assert!(link.canonicalize().unwrap().starts_with(root));
    fs::write(root.join("src/main.rs"), MAIN).unwrap();
    installed(root, true);
    installed(neighbor, false);
    let vex = run_vex(&socket_bin(), root, &VexRun::offline());
    for (purl, uuid) in [(CRATE, CRATE_UUID), (SIX, python::HOSTED_UUID)] {
        assert_attested(
            vex.doc(),
            purl,
            uuid,
            Marker::Applied,
            &[(python::GHSA, &[python::CVE])],
        );
    }
    assert_eq!(python::snapshot(&original, &files), pristine);
    let copy = link.canonicalize().unwrap();
    run(root, &["apply", "--offline", "--json"]);
    assert_eq!(link.canonicalize().unwrap(), copy);
    // pnpm recreates its links on install. An identical reapply reuses
    // the copy and rollback restores the original relative link.
    install(root, pm, &["--offline", "--frozen-lockfile"]);
    assert_eq!(link.canonicalize().unwrap(), original);
    run(root, &["apply", "--offline", "--json"]);
    assert_eq!(link.canonicalize().unwrap(), copy);
    installed(root, true);
    run(root, &["rollback", "--offline", "--yes", "--json"]);
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert_eq!(python::snapshot(&link, &files), pristine);
    assert!(!copy.exists());
    fs::write(root.join("src/main.rs"), main).unwrap();
    installed(root, false);
}

// pnpm 13 defaults to a global virtual store. The two existing projects
// must see the same unmodified npm entry, even when a third project
// patches a hardlinked install from that same content store.
fn npm_agent_stores(first: &Path, second: &Path, pm: &str) {
    let file = "node_modules/left-pad/index.js";
    let shared = first.join(file);
    assert_eq!(
        shared.canonicalize().unwrap(),
        second.join(file).canonicalize().unwrap()
    );
    let before = fs::read(&shared).unwrap();
    let after = [super::MARKER.as_bytes(), &before].concat();
    let stage = |root: &Path| {
        stage_patch(
            root,
            super::UUID,
            super::PURL,
            "package/index.js",
            &before,
            &after,
        );
    };
    let apply = ["apply", "--offline", "--json"];
    stage(first);
    let (code, stdout, stderr) = super::run_socket(first, &apply);
    assert_ne!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("virtualStoreType: project"),
        "{stdout}\n{stderr}"
    );
    assert_eq!(fs::read(&shared).unwrap(), before);

    let local = first.parent().unwrap().join("local");
    fs::create_dir_all(&local).unwrap();
    fs::write(local.join("package.json"), PACKAGE_JSON).unwrap();
    fs::write(
        local.join("pnpm-workspace.yaml"),
        "virtualStoreType: project\npackageImportMethod: hardlink\n",
    )
    .unwrap();
    install(&local, pm, &["--offline", "--no-frozen-lockfile"]);
    stage(&local);
    run(&local, &apply);
    assert_eq!(fs::read(local.join(file)).unwrap(), after);
    assert_eq!(fs::read(second.join(file)).unwrap(), before);
    run(&local, &["rollback", "--offline", "--yes", "--json"]);
    assert_eq!(fs::read(local.join(file)).unwrap(), before);
    assert_eq!(fs::read(&shared).unwrap(), before);
}

fn mixed(root: &Path, pm: &str) {
    // Supply the pristine crate to the same prebuilt artifact service
    // fixture used in the Cargo build matrix. Never change the real slot.
    let original = python::snapshot(
        root,
        &[
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "package.json",
            "Cargo.toml",
            "Cargo.lock",
            "pylock.toml",
            "pyproject.toml",
            ".cargo/config.toml",
        ],
    );
    let main = fs::read(root.join("src/main.rs")).unwrap();
    check(
        hermetic::tool_command("git")
            .current_dir(root)
            .args(["init", "-q"]),
    );
    stage_vendor(root);
    let cache = root.parent().unwrap().join("fixture-cache");
    fs_tree::copy_tree(&root.join(CRATE_DIR), &cache.join("itoa-1.0.15"));
    let fixture = python::prebuilt_common::Server::project_with_env(
        root,
        &[("CARGO_HOME", cache.to_str().unwrap())],
    );
    // A rule hiding the whole UUID cannot be overridden from inside it.
    fs::write(root.join(".gitignore"), ".socket/vendor/\n").unwrap();
    let mut blocked = hermetic::command(&socket_bin());
    fixture.command(&mut blocked);
    let blocked = blocked
        .current_dir(root)
        .args(["vendor", "--json"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&blocked.stdout).contains("vendor_artifact_gitignored"),
        "{blocked:?}"
    );
    assert!(!root.join(".socket/vendor/cargo").join(CRATE_UUID).exists());
    fs::write(root.join(".gitignore"), ".pnpm/\n").unwrap();
    let vendor = || {
        let mut cmd = hermetic::command(&socket_bin());
        fixture.command(&mut cmd);
        let env = check(cmd.current_dir(root).args(["vendor", "--json"]));
        assert_eq!(
            serde_json::from_str::<Value>(&env).unwrap()["summary"]["applied"],
            1,
            "{env}"
        );
    };
    // A vendored takeover can leave the agent's private crate behind
    // until rollback. Verify the original link before pnpm can recreate it.
    let crate_link = root.join(CRATE_DIR);
    let original_link = fs::read_link(&crate_link).unwrap();
    run(root, &["apply", "--offline", "--json"]);
    assert_ne!(fs::read_link(&crate_link).unwrap(), original_link);
    vendor();
    run(root, &["rollback", "--offline", "--yes", "--json"]);
    assert_eq!(fs::read_link(&crate_link).unwrap(), original_link);

    // A vendored scan keeps the record in the ledger alone. Its cache
    // restore must recognize both the original slot and an agent copy.
    let slot = crate_link.canonicalize().unwrap();
    let pristine = fs::read(slot.join("src/lib.rs")).unwrap();
    for private in [false, true] {
        stage_vendor(root);
        if private {
            run(root, &["apply", "--offline", "--json"]);
        }
        let live = fs::read_link(&crate_link).unwrap();
        assert_eq!(live != original_link, private);
        vendor();
        fs::remove_file(root.join(".socket/manifest.json")).unwrap();
        run(
            root,
            &["rollback", "--offline", "--dry-run", "--yes", "--json"],
        );
        assert_eq!(fs::read_link(&crate_link).unwrap(), live);
        run(root, &["rollback", "--offline", "--yes", "--json"]);
        assert_eq!(fs::read_link(&crate_link).unwrap(), original_link);
        assert!(fs::read(slot.join("src/lib.rs")).unwrap() == pristine);
        assert!(!root.join(".socket/vendor/cargo").join(CRATE_UUID).exists());
    }

    stage_vendor(root);
    vendor();
    let uuid = root.join(".socket/vendor/cargo").join(CRATE_UUID);
    let source = uuid.join(".pnpm/itoa-1.0.15/src/lib.rs");
    assert!(source.is_file());
    let ignore = uuid.join(".gitignore");
    let rules = fs::read(&ignore).unwrap();
    fs::remove_file(&ignore).unwrap();
    run(root, &["repair", "--offline", "--json"]);
    assert_eq!(fs::read(&ignore).unwrap(), rules);
    let ignored = hermetic::tool_command("git")
        .current_dir(root)
        .args(["check-ignore", "--no-index"])
        .arg(source.strip_prefix(root).unwrap())
        .output()
        .unwrap();
    assert_eq!(ignored.status.code(), Some(1), "{ignored:?}");
    let good = fs::read(&source).unwrap();
    fs::write(&source, b"damaged vendored crate").unwrap();
    fs::remove_file(&ignore).unwrap();
    let mut repair = hermetic::command(&socket_bin());
    fixture.command(&mut repair);
    check(
        repair
            .current_dir(root)
            .args(["repair", "--download-only", "--json"]),
    );
    assert_eq!(fs::read(&source).unwrap(), good);
    assert_eq!(fs::read(&ignore).unwrap(), rules);
    let server = python::ScanApi::start();
    let uri = server.uri();
    let orig = fs::read(site(root).join("six.py")).unwrap();
    let patched = [orig.as_slice(), python::PATCH_SUFFIX.as_bytes()].concat();
    let (leaf, wheel) = python::wheel_from_installed(&site(root), "1.16.0", &patched);
    let uuid = python::HOSTED_UUID;
    let url = format!(
        "{uri}/patch/pypi/six/1.16.0/{}/{uuid}/{leaf}",
        python::TOKEN
    );
    let view = patch_view(
        uuid,
        SIX,
        &[("six.py", &git_sha256(&patched))],
        &[(python::GHSA, &[python::CVE])],
    );
    server.mount(SIX, uuid, &url, wheel, view);
    let api = [
        "--api-url",
        &uri,
        "--patch-server-url",
        &uri,
        "--api-token",
        "fake-token",
        "--org",
        python::ORG,
        "--yes",
        "--json",
    ];
    let action = |args: &[&str]| run(root, &[args, &api].concat());
    let out = action(&["scan", "--mode=hosted", "--ecosystems=pypi"]);
    assert_eq!(out["summary"]["applied"], 1, "{out:#}");
    let lock = fs::read_to_string(root.join("pylock.toml")).unwrap();
    assert!(
        lock.contains(&url) && !lock.contains("archive ="),
        "pnpm needs the wheel itself"
    );
    install(root, pm, &["--frozen-lockfile"]);
    fs::write(root.join("src/main.rs"), MAIN).unwrap();
    installed(root, true);
    install(root, pm, &["--frozen-lockfile", "--offline"]);
    installed(root, true);
    let vex = run_vex(
        &socket_bin(),
        root,
        &VexRun {
            api_url: Some(uri.clone()),
            patch_server_url: Some(uri.clone()),
            api_token: Some("fake-token".into()),
            org: Some(python::ORG.to_string()),
            ..VexRun::default()
        },
    );
    for (purl, id, mode) in [
        (CRATE, CRATE_UUID, Marker::Vendored),
        (SIX, uuid, Marker::Redirected),
    ] {
        assert_attested(vex.doc(), purl, id, mode, &[(python::GHSA, &[python::CVE])]);
    }
    action(&["rollback"]);
    restored(root, original);
    fs::write(root.join("src/main.rs"), main).unwrap();
    install(root, pm, &["--frozen-lockfile", "--offline"]);
    installed(root, false);

    if pm.starts_with("pnpm@13.") || pm.starts_with("pnpm@12.29.") {
        let requirements = root.parent().unwrap().join("requirements");
        fs::create_dir_all(&requirements).unwrap();
        fs::write(
            requirements.join("pnpm-workspace.yaml"),
            "python:\n  enabled: true\n",
        )
        .unwrap();
        fs::write(
            requirements.join("requirements.txt"),
            "six==1.16.0 ; python_version >= '3.9'\n",
        )
        .unwrap();
        install(&requirements, pm, &["--no-frozen-lockfile"]);
        let original = python::snapshot(
            &requirements,
            &["pylock.toml", "requirements.txt", "pnpm-workspace.yaml"],
        );
        let action = |args: &[&str]| run(&requirements, &[args, &api].concat());
        let out = action(&["scan", "--mode=hosted", "--ecosystems=pypi"]);
        assert_eq!(out["summary"]["applied"], 1, "{out:#}");
        assert!(fs::read_to_string(requirements.join("requirements.txt"))
            .unwrap()
            .contains(&url));
        install(&requirements, pm, &["--frozen-lockfile"]);
        installed_python(&requirements, true);
        action(&["rollback"]);
        restored(&requirements, original);
        install(&requirements, pm, &["--offline", "--frozen-lockfile"]);
        installed_python(&requirements, false);
    }
}

fn restored(root: &Path, original: Vec<(String, Vec<u8>)>) {
    for (name, bytes) in original {
        assert!(
            fs::read(root.join(&name)).unwrap() == bytes,
            "rollback changed {name}"
        );
    }
}

#[test]
#[ignore = "real pnpm, Cargo, PyPI, crates.io and npm"]
fn pnpm_pinned_matrix_multi_ecosystem_cargo_and_python() {
    let version = std::env::var("SOCKET_PATCH_PNPM_E2E_VERSION").expect("matrix version");
    if !(version.starts_with("13.")
        || version
            .strip_prefix("12.")
            .and_then(|v| v.split('.').next()?.parse::<u32>().ok())
            .is_some_and(|minor| minor >= 4))
    {
        return;
    }
    let pm = format!("pnpm@{version}");
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let first = base.join("agent");
    let second = base.join("mixed");
    if version.starts_with("12.4.") {
        // These releases can race to set WAL mode on a new index.db
        // from the three installers. Let pnpm initialize its store
        // with the JavaScript dependency before enabling the others.
        fs::create_dir_all(&first).unwrap();
        fs::write(first.join("package.json"), PACKAGE_JSON).unwrap();
        install(&first, &pm, &["--no-frozen-lockfile"]);
    }
    for root in [&first, &second] {
        project(root);
        install(root, &pm, &["--no-frozen-lockfile"]);
    }
    agent(&first, &second, &pm);
    mixed(&second, &pm);
    if version.starts_with("13.") {
        npm_agent_stores(&first, &second, &pm);
    }
}
