//! `scan --mode hosted` sets a project up from the patch API's reference
//! response alone (#2625). Three lock shapes read the patched archive
//! itself: a classic `yarn.lock` (the tarball's `package.json`
//! dependencies, #591), a Yarn Berry entry with a `bin:` map (the tarball's
//! `package.json`, #718) and a `uv.lock` (the wheel's `METADATA`). A
//! reference that states them (`npmPackageJson`, `pypiWheelMetadata`)
//! answers each, and the scan makes no archive request.
//!
//! Every case runs twice against one mock patch API: first with a
//! reference that states nothing, as a patch service without the fields
//! answers, and then with one that states the metadata. The first run
//! downloads the archive, the second requests none, and both write the
//! same lock, byte for byte.
//!
//! Runs the built binary as a subprocess against a wiremock patch API.

use std::path::Path;

use serde_json::{json, Value};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const ORG: &str = "test-org";
const TOKEN: &str = "33333333-3333-4333-8333-333333333333";

/// One patched package: its grant, and the archive the patch server serves.
struct Patched {
    purl: &'static str,
    uuid: &'static str,
    /// The served path of the archive, under the mock server.
    artifact: String,
    archive: Vec<u8>,
    /// The `artifacts` of its reference, the archive's URL as `{url}`.
    artifacts: Value,
}

impl Patched {
    fn url(&self, server: &MockServer) -> String {
        format!("{}{}", server.uri(), self.artifact)
    }
}

fn tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    for (name, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, name, *data).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

fn sha512_sri(bytes: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(bytes))
    )
}

fn sha1_hex(bytes: &[u8]) -> String {
    use sha1::Digest as _;
    hex::encode(sha1::Sha1::digest(bytes))
}

/// Replace every `{url}` string in `artifacts` with `url`.
fn with_url(artifacts: &Value, url: &str) -> Value {
    match artifacts {
        Value::String(s) if s == "{url}" => Value::String(url.to_string()),
        Value::Array(items) => Value::Array(items.iter().map(|v| with_url(v, url)).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), with_url(v, url)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The patch API for `patched`, its reference carrying `stated` (the
/// fields under test) beside the grant, and the archive served.
async fn mock_api(server: &MockServer, patched: &Patched, stated: &Value) {
    let (purl, uuid) = (patched.purl, patched.uuid);
    let url = patched.url(server);
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{
                "purl": purl,
                "patches": [{
                    "uuid": uuid, "purl": purl, "tier": "free",
                    "cveIds": [], "ghsaIds": [], "severity": "high",
                    "title": "fixture"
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
                "uuid": uuid, "purl": purl,
                "publishedAt": "2026-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free",
                "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    let mut reference = json!({
        "status": "granted",
        "url": url,
        "purl": purl,
        "artifacts": with_url(&patched.artifacts, &url),
        "registryOverride": null,
    });
    for (field, value) in stated.as_object().unwrap() {
        reference[field] = value.clone();
    }
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "results": { uuid: reference } })),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uuid": uuid, "purl": purl,
            "publishedAt": "2026-01-01T00:00:00Z",
            "files": {},
            "vulnerabilities": {},
            "description": "x", "license": "MIT", "tier": "free"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(patched.artifact.clone()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(patched.archive.clone(), "application/octet-stream"),
        )
        .mount(server)
        .await;
}

/// How many times the archive of `patched` was requested.
async fn archive_requests(server: &MockServer, patched: &Patched) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == patched.artifact)
        .count()
}

fn scan(root: &Path, api: &str) -> (i32, Value, String) {
    let cwd = root.to_str().unwrap().to_string();
    let (code, stdout, stderr) = common::run_with_env(
        root,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            &cwd,
            "--api-url",
            api,
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &[],
    );
    let doc: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("JSON envelope ({e}):\n{stdout}\n{stderr}"));
    (code, doc, stderr)
}

/// Scan a fresh copy of the project `write` lays out, against a patch API
/// whose reference carries `stated`. Returns the lock the scan left and
/// how many times it requested the archive.
async fn scan_with(
    server: &MockServer,
    patched: &Patched,
    stated: Value,
    write: &dyn Fn(&Path),
    lock: &str,
) -> (String, usize) {
    server.reset().await;
    mock_api(server, patched, &stated).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("proj");
    write(&root);
    let before = std::fs::read_to_string(root.join(lock)).unwrap();
    let (code, doc, stderr) = scan(&root, &server.uri());
    assert_eq!(code, 0, "{stated}: {doc:#}\n{stderr}");
    assert_eq!(
        common::envelope::hosted_pins(&doc),
        vec![(patched.purl.to_string(), patched.uuid.to_string())],
        "{stated}: {doc:#}\n{stderr}"
    );
    let after = std::fs::read_to_string(root.join(lock)).unwrap();
    assert_ne!(after, before, "{stated}: the scan pinned {lock}");
    (after, archive_requests(server, patched).await)
}

/// The two runs of one case: a reference that states nothing downloads the
/// archive, one that states `stated` requests none, and both leave the
/// same lock, which is returned.
async fn assert_reference_answers(
    patched: &Patched,
    stated: Value,
    write: &dyn Fn(&Path),
    lock: &str,
) -> String {
    let server = MockServer::start().await;
    let (downloaded, requests) = scan_with(&server, patched, json!({}), write, lock).await;
    assert_eq!(
        requests, 1,
        "a reference that states nothing downloads the archive once"
    );
    let (stated_lock, requests) = scan_with(&server, patched, stated, write, lock).await;
    assert_eq!(
        requests, 0,
        "a reference that states the metadata needs no archive"
    );
    assert_eq!(
        stated_lock, downloaded,
        "the lock written from the reference is the one written from the archive"
    );
    stated_lock
}

// ── Yarn classic ────────────────────────────────────────────────────────

const CLASSIC_UUID: &str = "55858558-5585-4558-8558-558558558558";

/// A classic lock holding `left-pad` and a block for `is-odd@^3.0.0`.
const CLASSIC_LOCK: &str = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\
# yarn lockfile v1\n\n\n\
is-odd@^3.0.0:\n  version \"3.0.1\"\n  \
resolved \"https://registry.yarnpkg.com/is-odd/-/is-odd-3.0.1.tgz#65101baf63c59f7b5c3a429e0a4e3d8ca7bd2d0b\"\n  \
integrity sha512-CQpnWPrDwmP1+SMHXZhtLtJv90yiyVfluGsX5iNCVkrhQtU3TQHsUWPG9wkdk9Lgd5yNpAg9jQEo90CBaXgWMA==\n\n\
left-pad@1.3.0:\n  version \"1.3.0\"\n  \
resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e\"\n  \
integrity sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==\n";

fn write_classic_project(root: &Path) {
    std::fs::create_dir_all(root.join("node_modules/left-pad")).unwrap();
    std::fs::write(
        root.join("package.json"),
        "{\n  \"name\": \"app\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \
         \"packageManager\": \"yarn@1.22.22\",\n  \
         \"dependencies\": {\n    \"left-pad\": \"1.3.0\"\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(root.join("yarn.lock"), CLASSIC_LOCK).unwrap();
    std::fs::write(
        root.join("node_modules/left-pad/package.json"),
        r#"{"name":"left-pad","version":"1.3.0"}"#,
    )
    .unwrap();
}

/// A patched `left-pad` whose `package.json` is `manifest`. `sha1` says
/// whether the grant carries the tarball's sha1 beside its sha512.
fn classic_patched(manifest: &str, sha1: bool) -> Patched {
    let archive = tgz(&[
        ("package/package.json", manifest.as_bytes()),
        ("package/index.js", b"module.exports = 'patched';\n"),
    ]);
    let mut integrity = json!({ "sha512": sha512_sri(&archive) });
    if sha1 {
        integrity["sha1"] = json!(sha1_hex(&archive));
    }
    Patched {
        purl: "pkg:npm/left-pad@1.3.0",
        uuid: CLASSIC_UUID,
        artifact: format!("/patch/npm/left-pad/1.3.0/{TOKEN}/{CLASSIC_UUID}/left-pad-1.3.0.tgz"),
        artifacts: json!([{ "kind": "tarball", "url": "{url}", "integrity": integrity }]),
        archive,
    }
}

/// The patched package adds a dependency whose range only the
/// `devDependencies` say: yarn 1 locks `is-odd` under `^3.0.0`, the
/// first range that is not `*` (#1558), and the lock holds a block for
/// that descriptor. A reference that left `devDependencies` out would
/// lock `is-odd@*`, which no block is keyed by.
const CLASSIC_MANIFEST: &str = r#"{"name":"left-pad","version":"1.3.0","dependencies":{"is-odd":"*"},"devDependencies":{"is-odd":"^3.0.0"}}"#;

#[tokio::test]
async fn classic_yarn_pin_reads_the_package_json_the_reference_states() {
    let patched = classic_patched(CLASSIC_MANIFEST, true);
    let lock = assert_reference_answers(
        &patched,
        json!({ "npmPackageJson": CLASSIC_MANIFEST }),
        &write_classic_project,
        "yarn.lock",
    )
    .await;
    assert!(
        lock.contains(&format!(
            "#{}\"\n  integrity {}\n  dependencies:\n    is-odd \"^3.0.0\"\n",
            sha1_hex(&patched.archive),
            sha512_sri(&patched.archive)
        )),
        "the pin carries the patched package's dependencies:\n{lock}"
    );
}

#[tokio::test]
async fn classic_yarn_pin_rejects_a_digest_that_the_archive_cannot_verify() {
    let server = MockServer::start().await;
    for (key, value, stated) in [
        ("sha512", "", true),
        ("sha512", "sha512-x", true),
        ("sha512", "sha512-YQ==", true),
        ("sha1", "0000000000000000000000000000000000000000", false),
    ] {
        let mut patched = classic_patched(CLASSIC_MANIFEST, true);
        patched.artifacts[0]["integrity"][key] = json!(value);
        server.reset().await;
        let fields = if stated {
            json!({ "npmPackageJson": CLASSIC_MANIFEST })
        } else {
            json!({})
        };
        mock_api(&server, &patched, &fields).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        write_classic_project(&root);

        let (_, doc, stderr) = scan(&root, &server.uri());
        assert!(
            common::envelope::hosted_pins(&doc).is_empty(),
            "{doc:#}\n{stderr}"
        );
        assert!(
            common::envelope::mode_events(&doc, "hosted")
                .iter()
                .any(|e| e["action"] == "skipped" && e["errorCode"] == "npm_tarball_unavailable"),
            "{doc:#}\n{stderr}"
        );
        assert_eq!(archive_requests(&server, &patched).await, 1);
        assert_eq!(
            std::fs::read_to_string(root.join("yarn.lock")).unwrap(),
            CLASSIC_LOCK
        );
    }
}

/// The tarball's sha1 is the `resolved` fragment of a classic pin (#558).
/// A grant without one leaves the tarball as its only source, so the scan
/// still downloads it, whatever the reference states.
#[tokio::test]
async fn classic_yarn_pin_without_a_granted_sha1_still_downloads() {
    let patched = classic_patched(CLASSIC_MANIFEST, false);
    let server = MockServer::start().await;
    let (lock, requests) = scan_with(
        &server,
        &patched,
        json!({ "npmPackageJson": CLASSIC_MANIFEST }),
        &write_classic_project,
        "yarn.lock",
    )
    .await;
    assert_eq!(requests, 1, "the tarball is read once, for its sha1");
    assert!(
        lock.contains(&format!("#{}\"\n", sha1_hex(&patched.archive))),
        "{lock}"
    );
}

// ── Yarn Berry ──────────────────────────────────────────────────────────

const BERRY_UUID: &str = "71717171-7171-4171-8171-717171717171";

fn berry_lock() -> String {
    format!(
        "# This file is generated by running \"yarn install\" inside your project.\n\
         # Manual changes might be lost - proceed with caution!\n\n\
         __metadata:\n  version: 8\n  cacheKey: 10c0\n\n\
         \"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  \
         dependencies:\n    uuid: \"npm:^9.0.0\"\n  languageName: unknown\n  linkType: soft\n\n\
         \"uuid@npm:^9.0.0\":\n  version: 9.0.1\n  resolution: \"uuid@npm:9.0.1\"\n  \
         bin:\n    uuid: dist/bin/uuid\n  checksum: 10c0/{}\n  languageName: node\n  \
         linkType: hard\n",
        "1".repeat(128)
    )
}

fn write_berry_project(root: &Path) {
    std::fs::create_dir_all(root.join("node_modules/uuid")).unwrap();
    std::fs::write(
        root.join("package.json"),
        "{\n  \"name\": \"app\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \
         \"dependencies\": {\n    \"uuid\": \"^9.0.0\"\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".yarnrc.yml"),
        "nodeLinker: node-modules\nenableGlobalCache: false\n",
    )
    .unwrap();
    std::fs::write(root.join("yarn.lock"), berry_lock()).unwrap();
    std::fs::write(
        root.join("node_modules/uuid/package.json"),
        r#"{"name":"uuid","version":"9.0.1","bin":{"uuid":"./dist/bin/uuid"}}"#,
    )
    .unwrap();
}

/// A patched `uuid` whose `package.json` is `manifest`.
fn berry_patched(manifest: &str) -> Patched {
    let archive = tgz(&[
        ("package/package.json", manifest.as_bytes()),
        ("package/dist/bin/uuid", b"#!/usr/bin/env node\n"),
    ]);
    Patched {
        purl: "pkg:npm/uuid@9.0.1",
        uuid: BERRY_UUID,
        artifact: format!("/patch/npm/uuid/9.0.1/{TOKEN}/{BERRY_UUID}/uuid-9.0.1.tgz"),
        artifacts: json!([
            { "kind": "tarball", "url": "{url}", "integrity": { "sha512": sha512_sri(&archive) } },
            { "kind": "yarn-berry-zip", "url": "{url}",
              "integrity": { "yarnBerry10c0": format!("10c0/{}", "7".repeat(128)) } }
        ]),
        archive,
    }
}

/// A string `bin` names the package itself, so the pin's `bin:` map needs
/// the manifest's `name` beside it.
#[tokio::test]
async fn berry_bin_pin_reads_the_package_json_the_reference_states() {
    let manifest = r#"{"name":"uuid","version":"9.0.1","bin":"./dist/bin/uuid"}"#;
    let lock = assert_reference_answers(
        &berry_patched(manifest),
        json!({ "npmPackageJson": manifest }),
        &write_berry_project,
        "yarn.lock",
    )
    .await;
    assert!(
        lock.contains(&format!(
            "  bin:\n    uuid: ./dist/bin/uuid\n  checksum: 10c0/{}\n",
            "7".repeat(128)
        )),
        "the pin carries the patched package's bin map:\n{lock}"
    );
}

/// Yarn reads no `directories.bin`, where a registry lists the commands
/// under it: the tarball's own `package.json` is what the reference
/// states, and the pin has no `bin:` map, as from the download.
#[tokio::test]
async fn berry_pin_of_a_directories_bin_package_has_no_bin_map() {
    let manifest = r#"{"name":"uuid","version":"9.0.1","directories":{"bin":"dist/bin"}}"#;
    let lock = assert_reference_answers(
        &berry_patched(manifest),
        json!({ "npmPackageJson": manifest }),
        &write_berry_project,
        "yarn.lock",
    )
    .await;
    assert!(!lock.contains("  bin:\n"), "{lock}");
}

/// A stated text that is no `package.json` (or no string at all) is no
/// answer: the tarball is downloaded and read, as for a reference that
/// states nothing.
#[tokio::test]
async fn unusable_stated_package_json_falls_back_to_the_download() {
    let manifest = r#"{"name":"uuid","version":"9.0.1","bin":"./dist/bin/uuid"}"#;
    let patched = berry_patched(manifest);
    let server = MockServer::start().await;
    let (downloaded, _) = scan_with(
        &server,
        &patched,
        json!({}),
        &write_berry_project,
        "yarn.lock",
    )
    .await;
    for unusable in [json!("[]"), json!("{"), json!(""), json!(7), Value::Null] {
        let (lock, requests) = scan_with(
            &server,
            &patched,
            json!({ "npmPackageJson": unusable }),
            &write_berry_project,
            "yarn.lock",
        )
        .await;
        assert_eq!(requests, 1, "{unusable}: the tarball is downloaded");
        assert_eq!(lock, downloaded, "{unusable}");
    }
}

// ── uv ──────────────────────────────────────────────────────────────────

const UV_UUID: &str = "11111111-1111-4111-8111-111111111111";
const WHEEL: &str = "aaa_pkg-1.0.0-py3-none-any.whl";

/// The header block of the patched wheel's `METADATA`.
const WHEEL_HEADERS: &str = "Metadata-Version: 2.1\nName: aaa-pkg\nVersion: 1.0.0\n\
Requires-Dist: requests>=2\nProvides-Extra: fast\n";

/// The patched wheel: [`WHEEL_HEADERS`], then a description that quotes a
/// requirement line no header declares.
fn uv_patched() -> Patched {
    use std::io::Write as _;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer
            .start_file("aaa_pkg-1.0.0.dist-info/METADATA", opts)
            .unwrap();
        writer
            .write_all(
                format!("{WHEEL_HEADERS}\nA description.\nRequires-Dist: not-a-header\n")
                    .as_bytes(),
            )
            .unwrap();
        writer.finish().unwrap();
    }
    let archive = buf.into_inner();
    Patched {
        purl: "pkg:pypi/aaa-pkg@1.0.0",
        uuid: UV_UUID,
        artifact: format!("/patch/pypi/aaa-pkg/1.0.0/{TOKEN}/{UV_UUID}/{WHEEL}"),
        artifacts: json!([{
            "kind": "tarball", "url": "{url}",
            "integrity": { "sha256": common::sha256_hex(&archive) }
        }]),
        archive,
    }
}

fn write_uv_project(root: &Path) {
    std::fs::create_dir_all(root).unwrap();
    std::fs::write(
        root.join("pyproject.toml"),
        "[project]\nname = \"socket-uv-fixture\"\nversion = \"0.1.0\"\n\
         requires-python = \">=3.9\"\ndependencies = [\"aaa-pkg==1.0.0\"]\n",
    )
    .unwrap();
    std::fs::write(
        root.join("uv.lock"),
        format!(
            "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n\
             [[package]]\nname = \"aaa-pkg\"\nversion = \"1.0.0\"\n\
             source = {{ registry = \"https://pypi.org/simple\" }}\nwheels = [\n    \
             {{ url = \"https://files.pythonhosted.org/packages/xx/{WHEEL}\", hash = \"sha256:{}\" }},\n]\n\n\
             [[package]]\nname = \"socket-uv-fixture\"\nversion = \"0.1.0\"\n\
             source = {{ virtual = \".\" }}\ndependencies = [\n    {{ name = \"aaa-pkg\" }},\n]\n\n\
             [package.metadata]\nrequires-dist = [{{ name = \"aaa-pkg\", specifier = \"==1.0.0\" }}]\n",
            "0".repeat(64)
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn uv_lock_pin_reads_the_wheel_metadata_the_reference_states() {
    let lock = assert_reference_answers(
        &uv_patched(),
        json!({ "pypiWheelMetadata": WHEEL_HEADERS }),
        &write_uv_project,
        "uv.lock",
    )
    .await;
    assert!(
        lock.contains("{ name = \"requests\", specifier = \">=2\" }")
            && lock.contains("provides-extras = [\"fast\"]"),
        "the pin carries the wheel's dependency metadata:\n{lock}"
    );
    assert!(!lock.contains("not-a-header"), "{lock}");
}

/// Metadata the wheel's own would be refused for (no `Name`) is no answer:
/// the wheel is downloaded and read, as for a reference that states
/// nothing.
#[tokio::test]
async fn unusable_stated_wheel_metadata_falls_back_to_the_download() {
    let patched = uv_patched();
    let server = MockServer::start().await;
    let (downloaded, _) =
        scan_with(&server, &patched, json!({}), &write_uv_project, "uv.lock").await;
    let (lock, requests) = scan_with(
        &server,
        &patched,
        json!({ "pypiWheelMetadata": "Metadata-Version: 2.1\nVersion: 1.0.0\n" }),
        &write_uv_project,
        "uv.lock",
    )
    .await;
    assert_eq!(requests, 1, "the wheel is downloaded");
    assert_eq!(lock, downloaded);
}
