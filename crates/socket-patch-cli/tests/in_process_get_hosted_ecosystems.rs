//! In-process `get <uuid> --mode hosted` coverage for the ecosystems that
//! have NO hermetic hosted e2e today: pypi (requirements.txt), maven
//! (pom.xml — fail-closed suffixed-version pin), nuget (nuget.config +
//! packages.lock.json), composer (composer.lock), plus the deno negative
//! (no redirect rewriter exists for deno — a granted reference must land
//! NOTHING).
//!
//! Modeled on `in_process_get_modes.rs` (view + patches/package reference
//! mocks; disk-state assertions only — in-process `run()` prints its JSON
//! envelope to the real stdout, which these tests cannot capture) and on
//! `in_process_remote_ecosystems_apply.rs` (handcrafted no-toolchain project
//! layouts). The UUID identifier path is used throughout: it is EXEMPT from
//! installed narrowing, so no search endpoints and no installed packages are
//! needed — only the candidate lockfile(s) each core rewriter dispatches on
//! (`socket-patch-core/src/patch/redirect/mod.rs`). Reference-response
//! shapes are copied from the shared golden fixtures under
//! `socket-patch-core/tests/fixtures/redirect/` (the same camelCase
//! `registryOverride`/`identifiers` the API serves and `scan/hosted.rs`
//! deserializes into `DepOverride`).
//!
//! `#[serial]`: `get::run` mirrors env toggles into process-global env vars.

use std::path::Path;

#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;
#[path = "vex_pipenv_pip_steps/mod.rs"]
mod vex_pipenv_pip_steps;
#[path = "vlt_hosted_common/mod.rs"]
mod vlt_hosted_common;

use serial_test::serial;
use socket_patch_cli::commands::get::GetArgs;
use socket_patch_cli::commands::scan::ScanMode;
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: &str = "test-org";
/// The grant-token path level that precedes the patch uuid in hosted URLs.
const TOKEN: &str = "11111111-1111-4111-8111-111111111111";

const BEFORE_BYTES: &[u8] = b"vulnerable\n";
const AFTER_BYTES: &[u8] = b"patched\n";

fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn get_hosted_args(identifier: &str, cwd: &Path, api_url: String) -> GetArgs {
    GetArgs {
        common: socket_patch_cli::args::GlobalArgs {
            org: Some(ORG.to_string()),
            cwd: cwd.to_path_buf(),
            yes: true,
            api_token: Some("fake-token-for-tests".to_string()),
            api_url: Some(api_url),
            json: true,
            ..socket_patch_cli::args::GlobalArgs::default()
        },
        identifier: identifier.to_string(),
        id: false,
        cve: false,
        ghsa: false,
        package: false,
        save_only: false,
        all_releases: false,
        mode: Some(ScanMode::Hosted),
    }
}

/// The `view/{uuid}` body: real git-blob hashes + inline blob content.
fn view_json(uuid: &str, purl: &str) -> serde_json::Value {
    serde_json::json!({
        "uuid": uuid,
        "purl": purl,
        "publishedAt": "2024-01-01T00:00:00Z",
        "files": {
            "package/payload.txt": {
                "beforeHash": compute_git_sha256_from_bytes(BEFORE_BYTES),
                "afterHash": compute_git_sha256_from_bytes(AFTER_BYTES),
                "blobContent": b64(AFTER_BYTES),
            }
        },
        "vulnerabilities": {
            "GHSA-hhhh-eeee-xxxx": {
                "cves": ["CVE-2024-4321"],
                "summary": "get hosted ecosystems fixture",
                "severity": "high",
                "description": "d"
            }
        },
        "description": "get hosted ecosystems fixture",
        "license": "MIT",
        "tier": "free",
    })
}

/// `view/{uuid}` with real git-blob hashes + inline blob content — the shape
/// the UUID resolution AND the post-confirmation record fetch both read.
async fn mock_view(server: &MockServer, uuid: &str, purl: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view_json(uuid, purl)))
        .mount(server)
        .await;
}

/// The hosted reference grant for one uuid. `integrity` is the tarball
/// artifact's integrity object; `registry_override` is the camelCase
/// `registryOverride` (or `null` for URL-pinning ecosystems like pypi and
/// composer) — shapes copied from the redirect golden fixtures.
async fn mock_reference(
    server: &MockServer,
    uuid: &str,
    purl: &str,
    url: &str,
    integrity: serde_json::Value,
    registry_override: serde_json::Value,
) {
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": {
                uuid: {
                    "status": "granted",
                    "url": url,
                    "purl": purl,
                    "artifacts": [{
                        "kind": "tarball",
                        "url": url,
                        "integrity": integrity,
                    }],
                    "registryOverride": registry_override,
                }
            }
        })))
        .mount(server)
        .await;
}

/// Bodies of every reference request the mock saw — the anti-vacuity oracle
/// proving the grant flow actually ran (and ran once) for the right uuid.
async fn reference_bodies(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path().ends_with("/patches/package"))
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect()
}

/// Hosted mode's persistence contract: the lockfile edits ARE the store —
/// never the manifest, never blobs, and (v5) never the redirect ledger
/// (parity with `scan --mode hosted`).
fn assert_no_manifest_no_blobs(cwd: &Path) {
    vlt_hosted_common::assert_no_ledger(cwd);
    assert!(
        !cwd.join(".socket/manifest.json").exists(),
        "hosted mode must NOT write the manifest"
    );
    assert!(
        !cwd.join(".socket/blobs").exists(),
        "hosted mode must NOT persist blobs"
    );
}

// ---------------------------------------------------------------------------
// pypi — requirements.txt (requirements::rewrite)
// ---------------------------------------------------------------------------

/// A pip project pinning `requests==2.31.0`: the hosted grant must rewrite
/// that one line to `requests @ <hosted-url>#sha256=<hex>` (the integrity
/// pin fails closed on tampered bytes; a url fragment, not `--hash`, since
/// one `--hash` would put pip in hash-checking mode for the unhashed
/// `flask` line too — #376), leave the bystander line byte-identical — and
/// write no manifest and no ledger.
#[tokio::test]
#[serial]
async fn pypi_requirements_hosted_rewrites_pinned_line() {
    const UUID: &str = "a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a1";
    const PURL: &str = "pkg:pypi/requests@2.31.0";
    const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let url = format!(
        "https://patch.test/patch/pypi/requests/2.31.0/{TOKEN}/{UUID}/requests-2.31.0-py3-none-any.whl"
    );

    let server = MockServer::start().await;
    mock_view(&server, UUID, PURL).await;
    mock_reference(
        &server,
        UUID,
        PURL,
        &url,
        serde_json::json!({ "sha256": SHA256 }),
        serde_json::Value::Null,
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("requirements.txt"),
        "flask==2.0.1\nrequests==2.31.0\n",
    )
    .unwrap();

    let code =
        socket_patch_cli::commands::get::run(get_hosted_args(UUID, tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "get <uuid> --mode hosted (pypi) should succeed");

    let reqs = std::fs::read_to_string(tmp.path().join("requirements.txt")).unwrap();
    let expected_line = format!("requests @ {url}#sha256={SHA256}");
    assert!(
        reqs.lines().any(|l| l == expected_line),
        "requirements.txt must pin the hosted wheel URL + sha256; got:\n{reqs}"
    );
    assert!(
        !reqs.contains("requests==2.31.0"),
        "the upstream version pin must be replaced; got:\n{reqs}"
    );
    assert!(
        reqs.lines().any(|l| l == "flask==2.0.1"),
        "the bystander line must survive byte-identical; got:\n{reqs}"
    );

    assert_no_manifest_no_blobs(tmp.path());

    let bodies = reference_bodies(&server).await;
    assert_eq!(bodies.len(), 1, "exactly one reference request");
    assert!(bodies[0].contains(UUID));

    // Manifest-less VEX over what `get --mode hosted` committed (it never
    // writes a manifest). An EMPTY in-project venv keeps the crawl hermetic
    // (nothing installed: the `#sha256=` pin is the evidence); the grant's
    // origin is this test's patch server, hence `--patch-server-url`.
    let site = if cfg!(windows) {
        tmp.path().join(".venv/Lib/site-packages")
    } else {
        tmp.path().join(".venv/lib/python3.12/site-packages")
    };
    std::fs::create_dir_all(site).unwrap();
    vex_pipenv_pip_steps::run_manifestless_steps(&vex_pipenv_pip_steps::Steps {
        what: "get --mode hosted requirements.txt".into(),
        project: tmp.path(),
        purl: PURL,
        uuid: UUID,
        marker: vex_e2e_common::Marker::Redirected,
        vulns: Some(&[("GHSA-hhhh-eeee-xxxx", &["CVE-2024-4321"])]),
        records: vex_pipenv_pip_steps::Records::Mock(vec![(UUID.into(), view_json(UUID, PURL))]),
        patch_server_url: Some("https://patch.test".into()),
        product: "pkg:pypi/app@1.0.0",
        revert: &|p: &Path| {
            std::fs::write(
                p.join("requirements.txt"),
                "flask==2.0.1\nrequests==2.31.0\n",
            )
            .unwrap()
        },
        envs: Vec::new(),
        on_step: None,
        expect_verified: true,
    });
}

/// #475: pip resolves `==` under PEP 440, so `requests==2.31` (and
/// `==2.31.0.0`, `==02.31.0`) installs exactly the patched 2.31.0. The
/// hosted grant must rewrite each such pin instead of reporting "no entry"
/// and exiting 0 with the project unpatched.
#[tokio::test]
#[serial]
async fn pypi_requirements_hosted_rewrites_pep440_equivalent_pin() {
    const UUID: &str = "a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a2";
    const PURL: &str = "pkg:pypi/requests@2.31.0";
    const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let url = format!(
        "https://patch.test/patch/pypi/requests/2.31.0/{TOKEN}/{UUID}/requests-2.31.0-py3-none-any.whl"
    );

    for pin in ["requests==2.31", "requests==2.31.0.0", "Requests==02.31.0"] {
        let server = MockServer::start().await;
        mock_view(&server, UUID, PURL).await;
        mock_reference(
            &server,
            UUID,
            PURL,
            &url,
            serde_json::json!({ "sha256": SHA256 }),
            serde_json::Value::Null,
        )
        .await;

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("requirements.txt"),
            format!("flask==2.0.1\n{pin}\n"),
        )
        .unwrap();

        let code =
            socket_patch_cli::commands::get::run(get_hosted_args(UUID, tmp.path(), server.uri()))
                .await;
        assert_eq!(code, 0, "{pin}: get <uuid> --mode hosted should succeed");

        let reqs = std::fs::read_to_string(tmp.path().join("requirements.txt")).unwrap();
        assert_eq!(
            reqs,
            format!("flask==2.0.1\nrequests @ {url}#sha256={SHA256}\n"),
            "{pin}: the PEP 440-equivalent pin must be redirected"
        );
        assert_no_manifest_no_blobs(tmp.path());
    }
}

/// #721: Windows PowerShell 5.1 writes `pip freeze > requirements.txt` as
/// UTF-16 with a BOM, and pip installs from it. The hosted grant must not
/// treat that file as absent and exit 0 with the project unpatched: it is
/// refused by name (`candidate_file_unreadable`, exit 1), nothing written.
#[tokio::test]
#[serial]
async fn pypi_requirements_hosted_refuses_a_utf16_file() {
    const UUID: &str = "a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a3";
    const PURL: &str = "pkg:pypi/requests@2.31.0";
    const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let url = format!(
        "https://patch.test/patch/pypi/requests/2.31.0/{TOKEN}/{UUID}/requests-2.31.0-py3-none-any.whl"
    );

    let text = "flask==2.0.1\r\nrequests==2.31.0\r\n";
    let le: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let be: Vec<u8> = [0xFE, 0xFF]
        .into_iter()
        .chain(text.encode_utf16().flat_map(u16::to_be_bytes))
        .collect();
    for (what, bytes) in [("utf-16le", le), ("utf-16be", be)] {
        let server = MockServer::start().await;
        mock_view(&server, UUID, PURL).await;
        mock_reference(
            &server,
            UUID,
            PURL,
            &url,
            serde_json::json!({ "sha256": SHA256 }),
            serde_json::Value::Null,
        )
        .await;

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("requirements.txt"), &bytes).unwrap();

        let code =
            socket_patch_cli::commands::get::run(get_hosted_args(UUID, tmp.path(), server.uri()))
                .await;
        assert_eq!(
            code, 1,
            "{what}: a requirements.txt hosted mode cannot read must refuse, not exit 0 unpatched"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("requirements.txt")).unwrap(),
            bytes,
            "{what}: the refused file must stay byte-identical"
        );
        assert_no_manifest_no_blobs(tmp.path());
    }
}

// ---------------------------------------------------------------------------
// maven — pom.xml fail-closed suffixed-version pin (rewrite_maven_pom)
// ---------------------------------------------------------------------------

/// A pom pinning `commons-lang3@3.12.0`: a fail-closed grant (registryOverride
/// carrying `identifiers.mavenSuffixedVersion` + `mavenPomSha256`) must pin
/// the `-socket.<hex8>` SUFFIXED version — served ONLY by the injected Socket
/// `<repository>` (checksumPolicy fail), so a repo failure can never fall
/// back to the unpatched upstream jar — and merge the jar+pom sha256 pair
/// into the Maven trusted-checksums summary file.
#[tokio::test]
#[serial]
async fn maven_pom_hosted_pins_suffixed_version_fail_closed() {
    const UUID: &str = "b2b2b2b2-b2b2-4b2b-8b2b-b2b2b2b2b2b2";
    const PURL: &str = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";
    const SUFFIXED: &str = "3.12.0-socket.b2b2b2b2";
    const JAR_SHA256: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const POM_SHA256: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let index_url = format!("https://patch.test/patch-registry/maven/{TOKEN}/{UUID}/maven2");
    let url = format!(
        "https://patch.test/patch/maven/org.apache.commons/commons-lang3/3.12.0/{TOKEN}/{UUID}/commons-lang3-{SUFFIXED}.jar"
    );

    let server = MockServer::start().await;
    mock_view(&server, UUID, PURL).await;
    // Reference-response shape: the maven arm of the shared redirect golden
    // fixtures (socket-patch-core/tests/fixtures/redirect/maven/pom/basic).
    mock_reference(
        &server,
        UUID,
        PURL,
        &url,
        serde_json::json!({ "sha256": JAR_SHA256 }),
        serde_json::json!({
            "kind": "maven2",
            "indexUrl": index_url,
            "identifiers": {
                "name": "org.apache.commons/commons-lang3",
                "version": "3.12.0",
                "mavenGroupId": "org.apache.commons",
                "mavenArtifactId": "commons-lang3",
                "mavenSuffixedVersion": SUFFIXED,
                "mavenPomSha256": POM_SHA256,
            }
        }),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("pom.xml"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.socket.test</groupId>
  <artifactId>consumer</artifactId>
  <version>1.0.0</version>
  <packaging>jar</packaging>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
      <version>3.12.0</version>
    </dependency>
  </dependencies>
</project>
"#,
    )
    .unwrap();

    let pristine_pom = std::fs::read(tmp.path().join("pom.xml")).unwrap();

    let code =
        socket_patch_cli::commands::get::run(get_hosted_args(UUID, tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "get <uuid> --mode hosted (maven) should succeed");

    let pom = std::fs::read_to_string(tmp.path().join("pom.xml")).unwrap();
    assert!(
        pom.contains(&format!("<version>{SUFFIXED}</version>")),
        "the dependency must pin the suffixed version; got:\n{pom}"
    );
    assert!(
        !pom.contains("<version>3.12.0</version>"),
        "the bare upstream version must be gone (fail-closed); got:\n{pom}"
    );
    assert!(
        pom.contains(&format!("<id>socket-patch-{UUID}</id>")) && pom.contains(&index_url),
        "the Socket repository (id + index url) must be injected; got:\n{pom}"
    );
    assert!(
        pom.contains("<checksumPolicy>fail</checksumPolicy>"),
        "the injected repository must carry the fail transport checksum policy; got:\n{pom}"
    );

    // Trusted checksums: the jar AND the served pom, under the SUFFIXED
    // version's local-repo paths.
    let checksums =
        std::fs::read_to_string(tmp.path().join(".mvn/checksums/checksums.sha256")).unwrap();
    let repo_dir = format!("org/apache/commons/commons-lang3/{SUFFIXED}");
    assert!(
        checksums.contains(&format!(
            "{JAR_SHA256}  {repo_dir}/commons-lang3-{SUFFIXED}.jar"
        )),
        "trusted-checksums must pin the patched jar; got:\n{checksums}"
    );
    assert!(
        checksums.contains(&format!(
            "{POM_SHA256}  {repo_dir}/commons-lang3-{SUFFIXED}.pom"
        )),
        "trusted-checksums must pin the served pom; got:\n{checksums}"
    );
    let mvn_config = std::fs::read_to_string(tmp.path().join(".mvn/maven.config")).unwrap();
    assert!(
        mvn_config.contains("trustedChecksums"),
        "maven.config must enable the trusted-checksums post-processor; got:\n{mvn_config}"
    );

    assert_no_manifest_no_blobs(tmp.path());

    let bodies = reference_bodies(&server).await;
    assert_eq!(bodies.len(), 1, "exactly one reference request");
    assert!(bodies[0].contains(UUID));

    // The committed hosted state has no manifest: the standalone vex must
    // attest it from the pom wiring (the patch server here is the
    // configured `https://patch.test` origin). Blocking child processes +
    // the stand-in's own runtime: off the async test's runtime.
    let project = tmp.path().to_path_buf();
    std::thread::spawn(move || {
        maven_hosted_get_state_attests_without_manifest(&project, UUID, PURL, &pristine_pom)
    })
    .join()
    .expect("manifest-less vex leg");
}

/// #260: a pom whose only `commons-lang3` dependency sits in a `<profile>`
/// (read by Maven only when that profile is active). Lockfile discovery —
/// what `vex`, `list` and `rollback` read — never takes a profile-scoped
/// pin as wiring, so the run must not claim the redirect; it used to be
/// confirmed by substring once any Socket text landed in the pom. Nothing
/// may be written for it.
#[tokio::test]
#[serial]
async fn maven_profile_scoped_dependency_is_not_redirected() {
    const UUID: &str = "b3b3b3b3-b3b3-4b3b-8b3b-b3b3b3b3b3b3";
    const PURL: &str = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";
    const SUFFIXED: &str = "3.12.0-socket.b3b3b3b3";
    let index_url = format!("https://patch.test/patch-registry/maven/{TOKEN}/{UUID}/maven2");
    let url = format!(
        "https://patch.test/patch/maven/org.apache.commons/commons-lang3/3.12.0/{TOKEN}/{UUID}/commons-lang3-{SUFFIXED}.jar"
    );
    let server = MockServer::start().await;
    mock_view(&server, UUID, PURL).await;
    mock_reference(
        &server,
        UUID,
        PURL,
        &url,
        serde_json::json!({ "sha256": "c".repeat(64) }),
        serde_json::json!({
            "kind": "maven2",
            "indexUrl": index_url,
            "identifiers": {
                "name": "org.apache.commons/commons-lang3",
                "version": "3.12.0",
                "mavenGroupId": "org.apache.commons",
                "mavenArtifactId": "commons-lang3",
                "mavenSuffixedVersion": SUFFIXED,
                "mavenPomSha256": "d".repeat(64),
            }
        }),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let pom = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.socket.test</groupId>
  <artifactId>consumer</artifactId>
  <version>1.0.0</version>
  <profiles>
    <profile>
      <id>extra</id>
      <dependencies>
        <dependency>
          <groupId>org.apache.commons</groupId>
          <artifactId>commons-lang3</artifactId>
          <version>3.12.0</version>
        </dependency>
      </dependencies>
    </profile>
  </profiles>
</project>
"#;
    std::fs::write(tmp.path().join("pom.xml"), pom).unwrap();

    let code =
        socket_patch_cli::commands::get::run(get_hosted_args(UUID, tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "an unattributable pin is a skip, not a failure");
    assert_eq!(
        reference_bodies(&server).await.len(),
        1,
        "the grant flow ran (anti-vacuity)"
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("pom.xml")).unwrap(),
        pom,
        "a pin discovery never attributes is not written"
    );
    assert!(
        !tmp.path().join(".mvn").exists(),
        "no trusted-checksums wiring either"
    );
    assert_no_manifest_no_blobs(tmp.path());
}

/// Manifest-less VEX over what `get <uuid> --mode hosted` committed for a
/// maven pom (nothing installed: the fail-closed suffixed pin is the
/// evidence). v5 `get` writes no ledger, so: attested from the pom wiring +
/// the API record; `--offline` without a local record →
/// `record_unavailable` (zero requests); a pre-v5 ledger carrying the
/// record is an extra local record source, so the same offline run then
/// attests; (before that ledger exists) without `--patch-server-url` the
/// `patch.test` repository is not a Socket reference at all, so there is
/// nothing to attest (exit 2); and the pom reverted with the legacy ledger
/// kept → `redirect_unwired`, with and without `--no-verify`.
fn maven_hosted_get_state_attests_without_manifest(
    project: &Path,
    uuid: &str,
    purl: &str,
    pristine_pom: &[u8],
) {
    use vex_e2e_common::*;
    let vulns: [(&str, &[&str]); 1] = [("GHSA-hhhh-eeee-xxxx", &["CVE-2024-4321"])];
    let view = patch_view(
        uuid,
        purl,
        &[("commons-lang3-3.12.0.jar", &git_sha256(AFTER_BYTES))],
        &vulns,
    );
    let api = PatchApi::start(vec![(uuid.to_string(), view.clone())]);
    let m2 = tempfile::tempdir().unwrap();
    let run = VexRun {
        product: Some("pkg:maven/dev.socket.test/consumer@1.0.0".to_string()),
        patch_server_url: Some("https://patch.test".to_string()),
        ..VexRun::online(&api)
    }
    .env("MAVEN_REPO_LOCAL", m2.path().as_os_str());

    vlt_hosted_common::assert_no_ledger(project);
    let out = run_vex(&binary(), project, &run);
    assert_eq!(out.code, Some(0), "{out}");
    assert_attested(out.doc(), purl, uuid, Marker::Redirected, &vulns);
    assert!(api.view_requests(uuid) >= 1, "record fetched from the API");

    let quiet = PatchApi::empty();
    let offline = VexRun {
        offline: true,
        proxy_url: Some(quiet.uri()),
        ..run.clone()
    };
    let out = run_vex(&binary(), project, &offline);
    assert_eq!(out.code, Some(1), "{out}");
    assert_not_attested(&out.envelope, purl, "record_unavailable");
    quiet.assert_no_requests();

    let out = run_vex(
        &binary(),
        project,
        &VexRun {
            patch_server_url: None,
            ..run.clone()
        },
    );
    assert_eq!(
        out.code,
        Some(2),
        "not a Socket host without the override: {out}"
    );

    vlt_hosted_common::write_legacy_ledger(
        project,
        &[(purl, vlt_hosted_common::legacy_record_from_view(&view))],
    );
    let out = run_vex(&binary(), project, &offline);
    assert_eq!(
        out.code,
        Some(0),
        "a pre-v5 ledger record serves offline: {out}"
    );
    assert_attested(out.doc(), purl, uuid, Marker::Redirected, &vulns);
    quiet.assert_no_requests();

    std::fs::write(project.join("pom.xml"), pristine_pom).unwrap();
    for no_verify in [false, true] {
        let out = run_vex(
            &binary(),
            project,
            &VexRun {
                offline: true,
                no_verify,
                ..run.clone()
            },
        );
        assert_eq!(out.code, Some(1), "reverted no_verify={no_verify}: {out}");
        assert_not_attested(&out.envelope, purl, "redirect_unwired");
    }
}

// ---------------------------------------------------------------------------
// nuget — nuget.config + packages.lock.json (rewrite_nuget)
// ---------------------------------------------------------------------------

/// A .NET project with a nuget.config (one nuget.org source) and a
/// packages.lock.json pinning Newtonsoft.Json: the grant must add the
/// per-patch Socket source + an EXCLUSIVE packageSourceMapping routing only
/// the patched id there (with a `*` fallback to nuget.org so every other
/// restore keeps resolving), and swap the lock's contentHash for the patched
/// artifact's sha512 (prefix-stripped).
#[tokio::test]
#[serial]
async fn nuget_hosted_wires_source_mapping_and_lock_hash() {
    const UUID: &str = "c3c3c3c3-c3c3-4c3c-8c3c-c3c3c3c3c3c3";
    const PURL: &str = "pkg:nuget/Newtonsoft.Json@13.0.3";
    const PATCHED_SHA512_SRI: &str =
        "sha512-NUGETPATCHEDcontenthashbase64NUGETPATCHEDcontenthashAA==";
    const PATCHED_CONTENT_HASH: &str = "NUGETPATCHEDcontenthashbase64NUGETPATCHEDcontenthashAA==";
    const UPSTREAM_CONTENT_HASH: &str = "UPSTREAMnugetHASHupstream==";
    let index_url = format!("https://patch.test/patch-registry/nuget/{TOKEN}/{UUID}/index.json");
    let url = format!(
        "https://patch.test/patch-registry/nuget/{TOKEN}/{UUID}/flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"
    );

    let server = MockServer::start().await;
    mock_view(&server, UUID, PURL).await;
    // Reference-response shape: the nuget packages-lock golden fixture
    // (socket-patch-core/tests/fixtures/redirect/nuget/packages-lock/basic).
    mock_reference(
        &server,
        UUID,
        PURL,
        &url,
        serde_json::json!({ "sha512": PATCHED_SHA512_SRI }),
        serde_json::json!({
            "kind": "nuget-v3",
            "indexUrl": index_url,
            "identifiers": {
                "name": "Newtonsoft.Json",
                "version": "13.0.3",
                "nugetIdLower": "newtonsoft.json",
                "nugetVersionNorm": "13.0.3",
            }
        }),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("nuget.config"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
</configuration>
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("packages.lock.json"),
        format!(
            r#"{{
  "version": 1,
  "dependencies": {{
    "net6.0": {{
      "Newtonsoft.Json": {{
        "type": "Direct",
        "requested": "[13.0.3, )",
        "resolved": "13.0.3",
        "contentHash": "{UPSTREAM_CONTENT_HASH}"
      }}
    }}
  }}
}}
"#
        ),
    )
    .unwrap();

    let code =
        socket_patch_cli::commands::get::run(get_hosted_args(UUID, tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "get <uuid> --mode hosted (nuget) should succeed");

    let config = std::fs::read_to_string(tmp.path().join("nuget.config")).unwrap();
    assert!(
        config.contains(&format!(
            r#"<add key="socket-patch-{UUID}" value="{index_url}" />"#
        )),
        "the Socket package source must be added; got:\n{config}"
    );
    assert!(
        config.contains(&format!(r#"<packageSource key="socket-patch-{UUID}">"#))
            && config.contains(r#"<package pattern="Newtonsoft.Json" />"#),
        "the mapping must route ONLY the patched id to the Socket source; got:\n{config}"
    );
    assert!(
        config.contains(r#"<packageSource key="nuget.org">"#)
            && config.contains(r#"<package pattern="*" />"#),
        "the pre-existing source needs a `*` fallback mapping or every other \
         package NU1100s; got:\n{config}"
    );

    let lock = std::fs::read_to_string(tmp.path().join("packages.lock.json")).unwrap();
    assert!(
        lock.contains(PATCHED_CONTENT_HASH),
        "contentHash must be the patched sha512 (SRI prefix stripped); got:\n{lock}"
    );
    assert!(
        !lock.contains(UPSTREAM_CONTENT_HASH),
        "the upstream contentHash must be replaced; got:\n{lock}"
    );
    assert!(
        lock.contains(r#""resolved": "13.0.3""#),
        "the resolved version stays the normalized 13.0.3; got:\n{lock}"
    );

    assert_no_manifest_no_blobs(tmp.path());

    let bodies = reference_bodies(&server).await;
    assert_eq!(bodies.len(), 1, "exactly one reference request");
    assert!(bodies[0].contains(UUID));

    // Manifest-less VEX over the wiring `get` just committed (hosted mode
    // never writes a manifest). Off the async runtime: the helper drives
    // the real binary and its own patch-API stand-in.
    let root = tmp.path().to_path_buf();
    tokio::task::spawn_blocking(move || nuget_hosted_manifestless_vex(&root, UUID, PURL))
        .await
        .unwrap();
}

/// #2859: the catch-all the grant writes names the sources the project
/// inherits from the repository's config (#354) however the project's
/// directory is spelled. Run from the project with the default `--cwd .`,
/// the parents were never read, so a private feed was left out of the
/// mapping and its packages stopped restoring.
#[tokio::test]
#[serial]
async fn nuget_hosted_catch_all_names_inherited_sources_under_every_cwd() {
    const UUID: &str = "c3c3c3c3-c3c3-4c3c-8c3c-c3c3c3c3c3c3";
    const PURL: &str = "pkg:nuget/Newtonsoft.Json@13.0.3";
    let index_url = format!("https://patch.test/patch-registry/nuget/{TOKEN}/{UUID}/index.json");
    let url = format!(
        "https://patch.test/patch-registry/nuget/{TOKEN}/{UUID}/flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"
    );
    // Per spelling: the exit code and the sources the catch-all names.
    let mut rows = Vec::new();
    for spelling in ["absolute", "named", "default"] {
        let server = MockServer::start().await;
        mock_view(&server, UUID, PURL).await;
        mock_reference(
            &server,
            UUID,
            PURL,
            &url,
            serde_json::json!({
                "sha512": "sha512-NUGETPATCHEDcontenthashbase64NUGETPATCHEDcontenthashAA=="
            }),
            serde_json::json!({
                "kind": "nuget-v3",
                "indexUrl": index_url,
                "identifiers": {
                    "name": "Newtonsoft.Json",
                    "version": "13.0.3",
                    "nugetIdLower": "newtonsoft.json",
                    "nugetVersionNorm": "13.0.3",
                }
            }),
        )
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let app = repo.join("app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir(repo.join(".git")).unwrap();
        // The repository's config: a private feed beside nuget.org.
        std::fs::write(
            repo.join("nuget.config"),
            r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="team" value="https://team.example/v3/index.json" />
  </packageSources>
</configuration>
"#,
        )
        .unwrap();
        std::fs::write(
            app.join("packages.lock.json"),
            r#"{
  "version": 1,
  "dependencies": {
    "net6.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "requested": "[13.0.3, )",
        "resolved": "13.0.3",
        "contentHash": "UPSTREAMnugetHASHupstream=="
      }
    }
  }
}
"#,
        )
        .unwrap();
        let prev = std::env::current_dir().unwrap();
        let cwd = match spelling {
            "absolute" => app.clone(),
            "named" => {
                std::env::set_current_dir(&repo).unwrap();
                std::path::PathBuf::from("app")
            }
            _ => {
                std::env::set_current_dir(&app).unwrap();
                std::path::PathBuf::from(".")
            }
        };
        let code =
            socket_patch_cli::commands::get::run(get_hosted_args(UUID, &cwd, server.uri())).await;
        std::env::set_current_dir(prev).unwrap();
        let config = std::fs::read_to_string(app.join("nuget.config")).unwrap_or_default();
        let catch_all: Vec<&str> = ["nuget.org", "team"]
            .into_iter()
            .filter(|key| {
                let mapped =
                    format!("<packageSource key=\"{key}\">\n      <package pattern=\"*\" />");
                config.contains(&mapped)
            })
            .collect();
        rows.push((spelling, code, catch_all));
    }
    let want = |spelling| (spelling, 0, vec!["nuget.org", "team"]);
    assert_eq!(rows, ["absolute", "named", "default"].map(want));
}

/// NuGet reads `NuGet.config` when no `nuget.config` exists: the grant must
/// wire that file in place, not author a `nuget.config` that shadows it.
#[tokio::test]
#[serial]
async fn nuget_hosted_wires_mixed_case_config_in_place() {
    const UUID: &str = "c4c4c4c4-c4c4-4c4c-8c4c-c4c4c4c4c4c4";
    const PURL: &str = "pkg:nuget/Newtonsoft.Json@13.0.3";
    let index_url = format!("https://patch.test/patch-registry/nuget/{TOKEN}/{UUID}/index.json");
    let url = format!(
        "https://patch.test/patch-registry/nuget/{TOKEN}/{UUID}/flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"
    );

    let server = MockServer::start().await;
    mock_view(&server, UUID, PURL).await;
    mock_reference(
        &server,
        UUID,
        PURL,
        &url,
        serde_json::json!({ "sha512": "sha512-NUGETPATCHED==" }),
        serde_json::json!({
            "kind": "nuget-v3",
            "indexUrl": index_url,
            "identifiers": {
                "name": "Newtonsoft.Json",
                "version": "13.0.3",
                "nugetIdLower": "newtonsoft.json",
                "nugetVersionNorm": "13.0.3",
            }
        }),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("NuGet.config"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="corp" value="https://nuget.corp.example/v3/index.json" />
  </packageSources>
</configuration>
"#,
    )
    .unwrap();
    let case_sensitive = !tmp.path().join("nuget.config").exists();

    let code =
        socket_patch_cli::commands::get::run(get_hosted_args(UUID, tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "get <uuid> --mode hosted (nuget) should succeed");

    let config = std::fs::read_to_string(tmp.path().join("NuGet.config")).unwrap();
    assert!(
        config.contains(&format!(
            r#"<add key="socket-patch-{UUID}" value="{index_url}" />"#
        )) && config.contains(r#"<add key="corp""#),
        "NuGet.config wired in place, its own source kept; got:\n{config}"
    );
    if case_sensitive {
        assert!(
            !tmp.path().join("nuget.config").exists(),
            "no shadowing nuget.config authored"
        );
    }
}

/// The manifest-less VEX steps for a nuget hosted checkout `get` wired
/// (`https://patch.test` is the configured patch-server origin; nothing is
/// installed, so the lock's re-pinned `contentHash` is the evidence). v5
/// `get` writes no ledger: attested from nuget.config, packages.lock.json
/// and the API record; `--offline` with no local record →
/// `record_unavailable` with zero requests; a pre-v5 ledger carrying the
/// record serves the offline run; wiring reverted with that ledger kept →
/// `redirect_unwired`, with and without `--no-verify`.
fn nuget_hosted_manifestless_vex(root: &Path, uuid: &str, purl: &str) {
    use vex_e2e_common::*;
    let store = tempfile::tempdir().unwrap();
    let vulns: &[(&str, &[&str])] = &[("GHSA-hhhh-eeee-xxxx", &["CVE-2024-4321"])];
    let view = patch_view(
        uuid,
        purl,
        &[("package/payload.txt", &git_sha256(AFTER_BYTES))],
        vulns,
    );
    let api = PatchApi::start(vec![(uuid.to_string(), view.clone())]);
    let run = |r: VexRun| {
        let r = VexRun {
            patch_server_url: Some("https://patch.test".to_string()),
            product: Some("pkg:nuget/app@1.0.0".to_string()),
            ..r
        }
        // An ambient ~/.nuget/packages copy must never be the evidence.
        .env("NUGET_PACKAGES", store.path());
        run_vex(&binary(), root, &r)
    };
    let omitted = |out: &VexOutcome, reason: &str| {
        assert_eq!(out.code, Some(1), "{reason}: {out}");
        let hit = out.envelope["events"].as_array().is_some_and(|events| {
            events.iter().any(|e| {
                e["action"] == "skipped"
                    && e["errorCode"] == reason
                    && e["purl"]
                        .as_str()
                        .is_some_and(|p| p.eq_ignore_ascii_case(purl))
            })
        });
        assert!(hit, "{purl} skipped with {reason}: {out}");
        assert_absent(out.doc.as_ref(), purl);
    };
    vlt_hosted_common::assert_no_ledger(root);
    let out = run(VexRun::online(&api));
    assert_eq!(out.code, Some(0), "lockfile wiring alone: {out}");
    assert_attested(out.doc(), purl, uuid, Marker::Redirected, vulns);
    assert!(api.view_requests(uuid) >= 1, "the record came from the API");
    let quiet = PatchApi::empty();
    omitted(
        &run(VexRun {
            proxy_url: Some(quiet.uri()),
            ..VexRun::offline()
        }),
        "record_unavailable",
    );
    quiet.assert_no_requests();

    vlt_hosted_common::write_legacy_ledger(
        root,
        &[(purl, vlt_hosted_common::legacy_record_from_view(&view))],
    );
    let out = run(VexRun::offline());
    assert_eq!(
        out.code,
        Some(0),
        "a pre-v5 ledger record serves offline: {out}"
    );
    assert_attested(out.doc(), purl, uuid, Marker::Redirected, vulns);

    std::fs::write(
        root.join("nuget.config"),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n    \
         <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n  \
         </packageSources>\n</configuration>\n",
    )
    .unwrap();
    let lock = std::fs::read_to_string(root.join("packages.lock.json")).unwrap();
    let re_pinned = lock_content_hash(&lock);
    std::fs::write(
        root.join("packages.lock.json"),
        lock.replace(&re_pinned, "UPSTREAMnugetHASHupstream=="),
    )
    .unwrap();
    for no_verify in [false, true] {
        let mut r = VexRun::offline();
        r.no_verify = no_verify;
        omitted(&run(r), "redirect_unwired");
    }
}

/// The `contentHash` value of the (single) lock entry.
fn lock_content_hash(lock: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(lock).unwrap();
    v["dependencies"]["net6.0"]["Newtonsoft.Json"]["contentHash"]
        .as_str()
        .unwrap()
        .to_string()
}

// ---------------------------------------------------------------------------
// composer — composer.lock (rewrite_composer_lock)
// ---------------------------------------------------------------------------

/// A PHP project whose composer.lock spells URLs with the `\/`-escaped
/// slashes older composer wrote: the grant must repoint the target entry's
/// dist block at the hosted zip (written raw — `artifact_url_present` accepts
/// either spelling, so the confirmation probe still counts it) and pin the
/// patched sha1 shasum, leaving the bystander package's escaped dist intact.
#[tokio::test]
#[serial]
async fn composer_lock_hosted_repoints_dist_minding_escaped_slashes() {
    const UUID: &str = "d4d4d4d4-d4d4-4d4d-8d4d-d4d4d4d4d4d4";
    const PURL: &str = "pkg:composer/monolog/monolog@3.5.0";
    const SHA1: &str = "abcdef0123456789abcdef0123456789abcdef01";
    let url = format!(
        "https://patch.test/patch/composer/monolog/monolog/3.5.0/{TOKEN}/{UUID}/monolog-3.5.0.zip"
    );

    let server = MockServer::start().await;
    mock_view(&server, UUID, PURL).await;
    // Reference-response shape: the composer golden fixture (dist.shasum
    // rides integrity.sha1; no registryOverride for composer).
    mock_reference(
        &server,
        UUID,
        PURL,
        &url,
        serde_json::json!({ "sha1": SHA1 }),
        serde_json::Value::Null,
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    // `\/`-escaped dist URLs, 4-space indent, `"key": "value"` spacing — the
    // exact shape composer writes (mirrors the escaped-slash-lock golden
    // fixture).
    std::fs::write(
        tmp.path().join("composer.lock"),
        r#"{
    "_readme": [
        "This file locks the dependencies of your project to a known state"
    ],
    "content-hash": "abc123def456abc123def456abc1",
    "packages": [
        {
            "name": "monolog/monolog",
            "version": "3.5.0",
            "dist": {
                "type": "zip",
                "url": "https:\/\/api.github.com\/repos\/Seldaek\/monolog\/zipball\/abc123",
                "reference": "abc123def456",
                "shasum": ""
            }
        },
        {
            "name": "psr/log",
            "version": "1.1.4",
            "dist": {
                "type": "zip",
                "url": "https:\/\/api.github.com\/repos\/php-fig\/log\/zipball\/d49695b909c3b7628b6289db5479a1c204601f11",
                "reference": "d49695b909c3b7628b6289db5479a1c204601f11",
                "shasum": ""
            }
        }
    ],
    "packages-dev": []
}
"#,
    )
    .unwrap();

    let code =
        socket_patch_cli::commands::get::run(get_hosted_args(UUID, tmp.path(), server.uri())).await;
    assert_eq!(
        code, 0,
        "get <uuid> --mode hosted (composer) should succeed"
    );

    let lock = std::fs::read_to_string(tmp.path().join("composer.lock")).unwrap();
    assert!(
        lock.contains(&format!(r#""url": "{url}""#)),
        "the dist url must point at the hosted zip (raw slashes); got:\n{lock}"
    );
    assert!(
        lock.contains(&format!(r#""shasum": "{SHA1}""#)),
        "the dist shasum must pin the patched artifact; got:\n{lock}"
    );
    assert!(
        !lock.contains("Seldaek"),
        "the upstream zipball url must be replaced (either slash spelling); got:\n{lock}"
    );
    assert!(
        lock.contains(r"https:\/\/api.github.com\/repos\/php-fig\/log\/zipball\/"),
        "the bystander package's escaped dist must stay byte-identical; got:\n{lock}"
    );

    assert_no_manifest_no_blobs(tmp.path());

    let bodies = reference_bodies(&server).await;
    assert_eq!(bodies.len(), 1, "exactly one reference request");
    assert!(bodies[0].contains(UUID));
}

// ---------------------------------------------------------------------------
// deno — negative: no rewriter, a grant must land NOTHING
// ---------------------------------------------------------------------------

/// No redirect rewriter edits deno's integrity entries today, and deno.lock
/// is deliberately absent from scan/hosted.rs's REDIRECT_CANDIDATE_FILES. A
/// GRANTED reference for a deno-ecosystem purl must therefore land nothing:
/// deno.lock byte-identical, no ledger (no record to attest — the patch is
/// NOT pinned anywhere), no manifest, and a calm exit 0 (skipped grants and
/// rewriter no-ops never flip the hosted exit). Covered for both purl
/// spellings: `pkg:jsr/` (deno's real purl type — see
/// crawlers/types.rs::test_from_purl_deno_jsr) and a defensive `pkg:deno/`.
#[tokio::test]
#[serial]
async fn deno_hosted_grant_lands_nothing() {
    const DENO_LOCK: &str = r#"{
  "version": "4",
  "specifiers": {
    "jsr:@std/path@0.220.0": "0.220.0"
  }
}
"#;
    for (uuid, purl) in [
        (
            "e5e5e5e5-e5e5-4e5e-8e5e-e5e5e5e5e5e5",
            "pkg:jsr/@std/path@0.220.0",
        ),
        (
            "f6f6f6f6-f6f6-4f6f-8f6f-f6f6f6f6f6f6",
            "pkg:deno/std-path@0.220.0",
        ),
    ] {
        let server = MockServer::start().await;
        mock_view(&server, uuid, purl).await;
        let url = format!(
            "https://patch.test/patch/deno/std-path/0.220.0/{TOKEN}/{uuid}/std-path-0.220.0.tgz"
        );
        mock_reference(
            &server,
            uuid,
            purl,
            &url,
            serde_json::json!({ "sha512": "sha512-DENOpatchedDENOpatched==" }),
            serde_json::Value::Null,
        )
        .await;

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("deno.lock"), DENO_LOCK).unwrap();

        let code =
            socket_patch_cli::commands::get::run(get_hosted_args(uuid, tmp.path(), server.uri()))
                .await;
        assert_eq!(code, 0, "{purl}: an unredirectable grant is a calm exit 0");

        assert_eq!(
            std::fs::read_to_string(tmp.path().join("deno.lock")).unwrap(),
            DENO_LOCK,
            "{purl}: deno.lock must stay byte-identical"
        );
        assert!(
            !tmp.path().join(".socket").exists(),
            "{purl}: nothing may be persisted — no ledger record (the patch \
             is not pinned anywhere, so recording it would attest a no-op), \
             no manifest, no blobs"
        );

        // Anti-vacuity: the engine really ran the grant flow — the reference
        // endpoint was asked for exactly this uuid; it just had nothing to
        // rewrite.
        let bodies = reference_bodies(&server).await;
        assert_eq!(bodies.len(), 1, "{purl}: exactly one reference request");
        assert!(bodies[0].contains(uuid), "{purl}: grant asked for the uuid");

        // Manifest-less VEX: nothing was wired, so there is nothing to
        // attest — and nothing is fetched — even with the grant's origin
        // configured as the patch server.
        let root = tmp.path().to_path_buf();
        let (u, p) = (uuid.to_string(), purl.to_string());
        tokio::task::spawn_blocking(move || {
            use vex_e2e_common::*;
            let api = PatchApi::start(vec![(
                u.clone(),
                patch_view(
                    &u,
                    &p,
                    &[("package/payload.txt", &git_sha256(AFTER_BYTES))],
                    &[],
                ),
            )]);
            for no_verify in [false, true] {
                let mut r = VexRun::online(&api);
                r.patch_server_url = Some("https://patch.test".to_string());
                r.no_verify = no_verify;
                let out = run_vex(&binary(), &root, &r);
                assert_eq!(out.code, Some(2), "{p}: {out}");
                assert_eq!(out.envelope["error"]["code"], "manifest_not_found", "{out}");
                assert_absent(out.doc.as_ref(), &p);
            }
            api.assert_no_requests();
        })
        .await
        .unwrap();
    }
}

/// vlt: `get <uuid> --mode hosted` over a lock-only vlt project pins the
/// node (UUID identifiers skip installed narrowing), preflights the
/// artifact, heals a warm store and emits the reinstall advisory.
#[tokio::test]
async fn vlt_hosted_get_pins_the_node_heals_and_emits_the_advisory() {
    use vlt_hosted_common as vlt;
    let server = MockServer::start().await;
    vlt::mock_all(&server).await;
    for warm in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        vlt::write_package_json(root);
        std::fs::write(
            root.join("vlt-lock.json"),
            vlt::vlt_lock(vlt::Era::V1, &[vlt::registry_node(vlt::TILDE_ID)]),
        )
        .unwrap();
        if warm {
            vlt::install_store(root, vlt::TILDE_ID, vlt::PRISTINE);
            vlt::write_hidden_lock(root, &[vlt::registry_node(vlt::TILDE_ID)]);
        }
        let cwd = root.to_str().unwrap().to_string();
        let uri = server.uri();

        let (code, doc, stderr) = vlt::run_json(
            root,
            &[
                "get",
                vlt::UUID,
                "--mode",
                "hosted",
                "--yes",
                "--cwd",
                &cwd,
                "--api-url",
                &uri,
                "--org",
                vlt::ORG,
                "--api-token",
                "fake",
            ],
            &[],
        );

        assert_eq!(code, 0, "{doc:#}\n{stderr}");
        assert_eq!(vlt::redirected(&doc), 1, "{doc:#}");
        assert_eq!(
            vlt::read(root, "vlt-lock.json"),
            vlt::vlt_lock(vlt::Era::V1, &[vlt::pinned_node(vlt::TILDE_ID, &server)])
        );
        let expected = if warm {
            vlt::advisory_invalidated(1)
        } else {
            vlt::ADVISORY_NOTHING_STALE.to_string()
        };
        assert_eq!(vlt::warning_detail(&doc, vlt::ADVISORY), expected);
        assert!(!vlt::store_dir(root, vlt::TILDE_ID).exists());
    }
}
