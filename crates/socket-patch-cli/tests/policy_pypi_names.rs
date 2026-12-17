//! socket.yml package specs and `scan --package` name PyPI projects by
//! their PEP 503 canonical name (#910). Every PyPI purl socket-patch builds
//! is canonical (`pkg:pypi/typing-extensions`), so before the fix a spec
//! spelled the way `requirements.txt` or `import` spells it
//! (`typing_extensions`, `typing.extensions`) never matched:
//! `ignorePackages` silently stopped excluding the package (the hosted scan
//! still rewrote requirements.txt), while `packages` and `--package`
//! silently selected nothing.
//!
//! Hermetic: the patch API and the hosted wheel are a wiremock.

#[path = "common/hermetic.rs"]
mod hermetic;

use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: &str = "test-org";
const PURL: &str = "pkg:pypi/typing-extensions@4.12.2";
const WHEEL: &str = "typing_extensions-4.12.2-py3-none-any.whl";
const UUID: &str = "aaaaaaaa-0000-4000-8000-000000000910";
const GRANT: &str = "11111111-1111-4111-8111-111111111910";
const REQUIREMENTS: &str = "typing_extensions==4.12.2\n";

/// How many hosted pins a run wrote (dry run: would write): its
/// `applied` / `verified` events with `details.mode: "hosted"` (v5.0's
/// `redirect.redirected`).
fn hosted_pinned(doc: &Value) -> u64 {
    doc["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| {
            e["details"]["mode"] == "hosted"
                && (e["action"] == "applied" || e["action"] == "verified")
        })
        .count() as u64
}

fn hosted_wheel() -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    for (name, content) in [
        ("typing_extensions.py", "SOCKET_PATCHED = 1\n"),
        (
            "typing_extensions-4.12.2.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: typing_extensions\nVersion: 4.12.2\n\n",
        ),
        (
            "typing_extensions-4.12.2.dist-info/WHEEL",
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        ),
        (
            "typing_extensions-4.12.2.dist-info/RECORD",
            "typing_extensions.py,,\ntyping_extensions-4.12.2.dist-info/METADATA,,\n\
             typing_extensions-4.12.2.dist-info/WHEEL,,\ntyping_extensions-4.12.2.dist-info/RECORD,,\n",
        ),
    ] {
        zip.start_file(name, opts).unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// A patch API offering one free patch for typing-extensions 4.12.2.
async fn api() -> MockServer {
    let server = MockServer::start().await;
    let wheel = hosted_wheel();
    let sha = hex::encode(Sha256::digest(&wheel));
    let route = format!("/patch/pypi/typing-extensions/4.12.2/{GRANT}/{UUID}/{WHEEL}");
    let hosted_url = format!("{}{route}", server.uri());
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{ "purl": PURL, "patches": [{
                "uuid": UUID, "purl": PURL, "tier": "free", "cveIds": [], "ghsaIds": [],
                "severity": "high", "title": "pep 503 policy fixture"
            }]}],
            "canAccessPaidPatches": false,
        })))
        .mount(&server)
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
        .mount(&server)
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
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(wheel))
        .mount(&server)
        .await;
    server
}

/// A pip project (`requirements.txt`) with typing_extensions 4.12.2
/// installed in a fixture venv, plus an optional socket.yml.
fn project(socket_yml: Option<&str>) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("proj");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("requirements.txt"), REQUIREMENTS).unwrap();
    if let Some(yml) = socket_yml {
        std::fs::write(root.join("socket.yml"), yml).unwrap();
    }
    let site = tmp.path().join("venv").join(if cfg!(windows) {
        "Lib/site-packages"
    } else {
        "lib/python3.11/site-packages"
    });
    let dist = site.join("typing_extensions-4.12.2.dist-info");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(
        dist.join("METADATA"),
        "Metadata-Version: 2.1\nName: typing_extensions\nVersion: 4.12.2\n",
    )
    .unwrap();
    std::fs::write(site.join("typing_extensions.py"), "\n").unwrap();
    (tmp, root)
}

/// `scan --json` through the hermetic test environment, with
/// `VIRTUAL_ENV` at the fixture venv.
fn scan(root: &Path, server: &MockServer, extra: &[&str]) -> (i32, Value) {
    let uri = server.uri();
    let mut cmd = hermetic::binary_command();
    cmd.args([
        "scan",
        "--yes",
        "--json",
        "--api-url",
        &uri,
        "--org",
        ORG,
        "--api-token",
        "fake-token",
        "--patch-server-url",
        &uri,
        "--ecosystems",
        "pypi",
    ])
    .args(extra)
    .arg("--cwd")
    .arg(root)
    .current_dir(root);
    cmd.env("SOCKET_TELEMETRY_DISABLED", "1")
        .env("VIRTUAL_ENV", root.join("../venv"));
    let out = cmd.output().expect("spawn socket-patch");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let env = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "--json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), env)
}

fn filtered_reasons(env: &Value) -> Vec<String> {
    env["policy"]["filtered"]
        .as_array()
        .map(|f| {
            f.iter()
                .filter(|e| e["purl"] == PURL)
                .filter_map(|e| e["reason"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn requirements(root: &Path) -> String {
    std::fs::read_to_string(root.join("requirements.txt")).unwrap()
}

/// Control: the canonical spelling was always honored.
#[tokio::test]
async fn hosted_ignore_packages_canonical_spelling_excludes() {
    let server = api().await;
    let (_tmp, root) = project(Some(
        "version: 2\npatches:\n  ignorePackages: [\"typing-extensions\"]\n",
    ));
    let (code, env) = scan(&root, &server, &["--mode", "hosted"]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(
        filtered_reasons(&env),
        ["policy_package_ignored"],
        "{env:#}"
    );
    assert_eq!(requirements(&root), REQUIREMENTS);
}

/// #910: every PEP 503-equivalent spelling excludes the package.
#[tokio::test]
async fn hosted_ignore_packages_matches_pep503_spellings() {
    let server = api().await;
    for spec in [
        "typing_extensions",
        "Typing_Extensions",
        "typing.extensions",
        "pkg:pypi/typing_extensions",
    ] {
        let (_tmp, root) = project(Some(&format!(
            "version: 2\npatches:\n  ignorePackages: [\"{spec}\"]\n"
        )));
        let (code, env) = scan(&root, &server, &["--mode", "hosted"]);
        assert_eq!(code, 0, "{spec}: {env:#}");
        assert_eq!(
            filtered_reasons(&env),
            ["policy_package_ignored"],
            "{spec} must exclude {PURL}: {env:#}"
        );
        assert_eq!(
            requirements(&root),
            REQUIREMENTS,
            "{spec}: requirements.txt must stay untouched"
        );
    }
}

/// #910: the agent-mode policy evaluation drops the ignored package too.
#[tokio::test]
async fn agent_ignore_packages_matches_pep503_spelling() {
    let server = api().await;
    let (_tmp, root) = project(Some(
        "version: 2\npatches:\n  ignorePackages: [\"typing_extensions\"]\n",
    ));
    let (code, env) = scan(&root, &server, &["--mode", "agent", "--dry-run"]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(
        filtered_reasons(&env),
        ["policy_package_ignored"],
        "{env:#}"
    );
}

/// #910: the `packages` allowlist admits a PEP 503-equivalent spelling.
#[tokio::test]
async fn hosted_packages_allowlist_matches_pep503_spelling() {
    let server = api().await;
    let (_tmp, root) = project(Some(
        "version: 2\npatches:\n  packages: [\"typing_extensions\"]\n",
    ));
    let (code, env) = scan(&root, &server, &["--mode", "hosted"]);
    assert_eq!(code, 0, "{env:#}");
    assert!(filtered_reasons(&env).is_empty(), "{env:#}");
    assert_eq!(hosted_pinned(&env), 1, "{env:#}");
    assert!(
        requirements(&root).contains(UUID),
        "{}",
        requirements(&root)
    );
}

/// #910: `scan --package` selects a PEP 503-equivalent spelling.
#[tokio::test]
async fn hosted_scan_package_flag_matches_pep503_spelling() {
    let server = api().await;
    let (_tmp, root) = project(None);
    let (code, env) = scan(
        &root,
        &server,
        &["--mode", "hosted", "--package", "typing_extensions"],
    );
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(hosted_pinned(&env), 1, "{env:#}");
    assert!(
        requirements(&root).contains(UUID),
        "{}",
        requirements(&root)
    );
}

/// [`project`] with `requirements.txt` pinning the release as `pin` spells
/// it and, without `installed`, an empty environment: the pin is then all
/// the scan has.
fn pinned_project(
    pin: &str,
    socket_yml: Option<&str>,
    installed: bool,
) -> (tempfile::TempDir, PathBuf) {
    let (tmp, root) = project(socket_yml);
    std::fs::write(
        root.join("requirements.txt"),
        format!("typing_extensions=={pin}\n"),
    )
    .unwrap();
    if !installed {
        let site = tmp.path().join("venv").join(if cfg!(windows) {
            "Lib/site-packages"
        } else {
            "lib/python3.11/site-packages"
        });
        std::fs::remove_dir_all(&site).unwrap();
        std::fs::create_dir_all(&site).unwrap();
    }
    (tmp, root)
}

/// The `policy.filtered[]` reasons for the package under any spelling of
/// its version.
fn filtered_reasons_any_spelling(env: &Value) -> Vec<String> {
    env["policy"]["filtered"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| {
            e["purl"]
                .as_str()
                .is_some_and(|purl| purl.starts_with("pkg:pypi/typing-extensions@"))
        })
        .filter_map(|e| e["reason"].as_str().map(str::to_string))
        .collect()
}

/// #2881: a versioned spec names a release, and PEP 440 spells one release
/// several ways. `requirements.txt` pins `typing_extensions==4.12.2.0`,
/// pip installs 4.12.2, and the patch is for `@4.12.2`. Every spelling of
/// the release in `ignorePackages` excludes the package, with and without
/// an installed copy: nothing is pinned and the requirement stays as
/// written.
#[tokio::test]
async fn hosted_ignore_packages_matches_pep440_spellings_of_a_release() {
    let server = api().await;
    let mut wrong = Vec::new();
    for installed in [true, false] {
        for (pin, spec) in [
            ("4.12.2.0", "pkg:pypi/typing-extensions@4.12.2"),
            ("4.12.2.0", "pkg:pypi/typing-extensions@4.12.2.0"),
            ("4.12.2", "pkg:pypi/typing-extensions@4.12.2.0"),
            ("4.12.2.0", "pkg:pypi/Typing_Extensions@04.12.2"),
        ] {
            let reqs = format!("typing_extensions=={pin}\n");
            let (_tmp, root) = pinned_project(
                pin,
                Some(&format!(
                    "version: 2\npatches:\n  ignorePackages: [\"{spec}\"]\n"
                )),
                installed,
            );
            let (code, env) = scan(&root, &server, &["--mode", "hosted"]);
            assert_eq!(code, 0, "{spec}: {env:#}");
            let reasons = filtered_reasons_any_spelling(&env);
            if hosted_pinned(&env) != 0
                || requirements(&root) != reqs
                || reasons.is_empty()
                || reasons.iter().any(|r| r != "policy_package_ignored")
            {
                wrong.push(format!(
                    "pin =={pin}, ignorePackages {spec}, installed {installed}: pinned {}, \
                     filtered {reasons:?}, requirements.txt {:?}",
                    hosted_pinned(&env),
                    requirements(&root)
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "ignorePackages did not exclude the release:\n{}",
        wrong.join("\n")
    );
}

/// #2881's control: a spec for another release of the project excludes
/// nothing, under a padded pin too.
#[tokio::test]
async fn hosted_ignore_packages_of_another_pypi_release_excludes_nothing() {
    let server = api().await;
    for (pin, spec) in [
        ("4.12.2", "pkg:pypi/typing-extensions@4.12.3"),
        ("4.12.2.0", "pkg:pypi/typing-extensions@4.12.2.1"),
        ("4.12.2.0", "pkg:pypi/typing-extensions@4.12.2.post1"),
    ] {
        let (_tmp, root) = pinned_project(
            pin,
            Some(&format!(
                "version: 2\npatches:\n  ignorePackages: [\"{spec}\"]\n"
            )),
            false,
        );
        let (code, env) = scan(&root, &server, &["--mode", "hosted"]);
        assert_eq!(code, 0, "{spec}: {env:#}");
        assert!(
            filtered_reasons_any_spelling(&env).is_empty(),
            "pin =={pin}, {spec}: {env:#}"
        );
        assert_eq!(hosted_pinned(&env), 1, "pin =={pin}, {spec}: {env:#}");
        assert!(
            requirements(&root).contains(UUID),
            "pin =={pin}, {spec}: {}",
            requirements(&root)
        );
    }
}

/// #2881: agent mode drops the ignored release too. The installed copy is
/// 4.12.2, and the spec carries the requirement's own padded spelling.
#[tokio::test]
async fn agent_ignore_packages_matches_a_pep440_spelling_of_a_release() {
    let server = api().await;
    let (_tmp, root) = pinned_project(
        "4.12.2.0",
        Some("version: 2\npatches:\n  ignorePackages: [\"pkg:pypi/typing-extensions@4.12.2.0\"]\n"),
        true,
    );
    let (code, env) = scan(&root, &server, &["--mode", "agent", "--dry-run"]);
    assert_eq!(code, 0, "{env:#}");
    let reasons = filtered_reasons_any_spelling(&env);
    assert!(
        !reasons.is_empty() && reasons.iter().all(|r| r == "policy_package_ignored"),
        "{env:#}"
    );
    let acted: Vec<&Value> = env["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["action"] == "applied" || e["action"] == "verified")
        .collect();
    assert!(
        acted.is_empty(),
        "the ignored release is not patched: {env:#}"
    );
}

/// #2881, the allow side: `patches.packages` and `scan --package` select a
/// pin spelled unlike the spec. Nothing is installed, so the padded pin is
/// the only purl the scan holds for the release.
#[tokio::test]
async fn hosted_allow_lists_select_a_pep440_spelling_of_a_release() {
    let server = api().await;
    let spec = "pkg:pypi/typing-extensions@4.12.2";
    let yml = format!("version: 2\npatches:\n  packages: [\"{spec}\"]\n");
    for (how, socket_yml, flags) in [
        ("patches.packages", Some(yml.as_str()), vec![]),
        ("--package", None, vec!["--package", spec]),
    ] {
        let (_tmp, root) = pinned_project("4.12.2.0", socket_yml, false);
        let args: Vec<&str> = ["--mode", "hosted"].into_iter().chain(flags).collect();
        let (code, env) = scan(&root, &server, &args);
        assert_eq!(code, 0, "{how}: {env:#}");
        assert!(
            filtered_reasons_any_spelling(&env).is_empty(),
            "{how}: {env:#}"
        );
        assert_eq!(hosted_pinned(&env), 1, "{how}: {env:#}");
        assert!(
            requirements(&root).contains(UUID),
            "{how}: {}",
            requirements(&root)
        );
    }
}
