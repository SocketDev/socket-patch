//! Vendoring a gem the Bundler lock names as precompiled platform gems:
//! one tree per locked platform, each from that platform's own patch, and
//! what a run says of it (one event per platform gem, one package).
//!
//! The patch service is a stand-in that answers in the shape of the wire
//! contract: the gem patch's reference lists every platform gem of the
//! version (`registryOverride.identifiers.gemBuilds`) with the patch of
//! each patched build, and each such patch serves that platform's gem
//! (`tarball`) and stub gemspec. No Bundler runs here.

use crate::common::envelope::find_event;
use crate::common::{binary, git_sha256, hermetic, sha256_hex};

use std::path::Path;

use base64::Engine as _;
use sha2::{Digest, Sha512};
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A name nothing on the developer's machine can have installed.
const NAME: &str = "sockplatgem";
const VERSION: &str = "1.0.0";
const PURL: &str = "pkg:gem/sockplatgem@1.0.0";
/// The gem's patch: the patch of its ruby gem.
const UUID: &str = "5eed0000-0000-4000-8000-000000000001";
/// A later patch of the gem.
const UUID_B: &str = "5eed0000-0000-4000-8000-000000000002";
const DARWIN: &str = "arm64-darwin";
const LINUX: &str = "x86_64-linux-gnu";
const DARWIN_UUID: &str = "5eed0000-0000-4000-8000-0000000000da";
const LINUX_UUID: &str = "5eed0000-0000-4000-8000-0000000000f1";
const LIB: &str = "lib/sockplatgem.rb";
const SO: &str = "lib/sockplatgem/ext.so";
const PRISTINE: &[u8] = b"module SockPlatGem; VERSION = '1.0.0'; end\n";
const PATCHED: &[u8] = b"module SockPlatGem; VERSION = '1.0.0'; SAFE = true; end\n";
const GHSA: &str = "GHSA-plat-form-gems";
const CVE: &str = "CVE-2026-31337";
const ORG: &str = "test-org";

const GEMFILE: &str = "source \"https://rubygems.org\"\n\ngem \"sockplatgem\", \"~> 1.0\"\n";

/// Bundler's lock of a project that takes the gem as precompiled platform
/// gems (no `CHECKSUMS`: a bundler 2.5 lock).
fn lock() -> String {
    format!(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    {NAME} ({VERSION}-{DARWIN})\n    \
         {NAME} ({VERSION}-{LINUX})\n\nPLATFORMS\n  {DARWIN}\n  {LINUX}\n\nDEPENDENCIES\n  \
         {NAME} (~> 1.0)\n\nBUNDLED WITH\n   2.5.22\n"
    )
}

/// A minimal `.gem`: an uncompressed tar whose `data.tar.gz` holds `files`.
fn make_gem(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut data = tar::Builder::new(Vec::new());
    for (path, bytes) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        data.append_data(&mut header, path, *bytes).unwrap();
    }
    let data_tar = data.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, &data_tar).unwrap();
    let data_tar_gz = gz.finish().unwrap();
    let mut gem = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(data_tar_gz.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    gem.append_data(&mut header, "data.tar.gz", data_tar_gz.as_slice())
        .unwrap();
    gem.into_inner().unwrap()
}

/// The patched Ruby file as the patch `uuid` ships it. The patch service
/// stamps the files of every patch with a header that names that patch, so
/// the same change is other bytes in the gem of each patch, and the record
/// of a platform gem's patch lists that gem's own hashes.
fn stamped(uuid: &str) -> Vec<u8> {
    let mut bytes =
        format!("# Socket Community Patch: https://socket.dev/patch/{uuid}\n").into_bytes();
    bytes.extend_from_slice(PATCHED);
    bytes
}

/// The patched gem of `platform`: the Ruby file as that platform's own
/// patch ships it, and the platform's own binary.
fn platform_gem(platform: &str) -> Vec<u8> {
    make_gem(&[
        (LIB, &stamped(build_uuid(platform))),
        (SO, platform.as_bytes()),
    ])
}

/// The gemspec upstream's gem for `platform` carries (its `metadata.gz`,
/// as YAML).
fn upstream_gemspec(platform: &str) -> String {
    format!(
        "--- !ruby/object:Gem::Specification\nname: {NAME}\nversion: \
         !ruby/object:Gem::Version\n  version: {VERSION}\nplatform: {platform}\nauthors:\n- \
         Socket\nextensions: []\nrequire_paths:\n- lib\nsummary: a synthetic fixture gem\n"
    )
}

/// Upstream's own gem of `platform`, which has no patched build: the
/// pristine Ruby file, upstream's binary, and its gemspec.
fn upstream_gem(platform: &str) -> Vec<u8> {
    let gz = |bytes: &[u8]| {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, bytes).unwrap();
        gz.finish().unwrap()
    };
    let binary = format!("upstream's {platform}");
    let data = make_gem(&[(LIB, PRISTINE), (SO, binary.as_bytes())]);
    // `make_gem` wraps the data archive alone: take it out and put the
    // gemspec beside it, as a gem holds them.
    let mut inner = tar::Archive::new(data.as_slice());
    let mut data_tar_gz = Vec::new();
    for entry in inner.entries().unwrap() {
        std::io::Read::read_to_end(&mut entry.unwrap(), &mut data_tar_gz).unwrap();
    }
    let mut gem = tar::Builder::new(Vec::new());
    let metadata = gz(upstream_gemspec(platform).as_bytes());
    for (name, bytes) in [("metadata.gz", &metadata), ("data.tar.gz", &data_tar_gz)] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        gem.append_data(&mut header, name, bytes.as_slice())
            .unwrap();
    }
    gem.into_inner().unwrap()
}

/// Where the registry of the gem patch `uuid` serves upstream's gem of
/// `platform`.
fn upstream_route(uuid: &str, platform: &str) -> String {
    format!("/patch-registry/gem/tok/{uuid}/s/4/gems/{NAME}-{VERSION}-{platform}.gem")
}

fn stub(platform: &str) -> Vec<u8> {
    format!(
        "Gem::Specification.new do |s|\n  s.name = \"{NAME}\"\n  s.version = \"{VERSION}\"\n  \
         s.platform = \"{platform}\"\n  s.summary = \"a synthetic fixture gem\"\n  \
         s.authors = [\"Socket\"]\n  s.require_paths = [\"lib\"]\nend\n"
    )
    .into_bytes()
}

fn sri(bytes: &[u8]) -> String {
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(bytes))
    )
}

fn build_uuid(platform: &str) -> &'static str {
    match platform {
        DARWIN => DARWIN_UUID,
        _ => LINUX_UUID,
    }
}

/// The gem patch's record as the patch API's view serves it.
fn patch_view() -> serde_json::Value {
    patch_view_of(UUID)
}

/// [`patch_view`] for the gem patch `uuid`.
fn patch_view_of(uuid: &str) -> serde_json::Value {
    serde_json::json!({
        "uuid": uuid,
        "purl": format!("{PURL}?platform=ruby"),
        "publishedAt": "2026-01-01T00:00:00Z",
        "files": {
            LIB: {
                "beforeHash": git_sha256(PRISTINE),
                "afterHash": git_sha256(&stamped(uuid)),
                "blobContent": base64::engine::general_purpose::STANDARD.encode(stamped(uuid)),
            }
        },
        "vulnerabilities": {
            GHSA: {
                "cves": [CVE],
                "summary": "a synthetic vulnerability",
                "severity": "high",
                "description": "details"
            }
        },
        "description": "synthetic platform gem vendor test patch",
        "license": "MIT",
        "tier": "free"
    })
}

/// The record of the patch of `platform`'s gem, as the patch API's view
/// serves it: that patch's own uuid, purl and file hashes.
fn build_view(platform: &str) -> serde_json::Value {
    let own = build_uuid(platform);
    let mut view = patch_view_of(own);
    view["purl"] = format!("{PURL}?platform={platform}").into();
    view
}

/// The files of that record as a vendor ledger keeps them for the build.
fn build_files(platform: &str) -> serde_json::Value {
    serde_json::json!({
        LIB: {
            "beforeHash": git_sha256(PRISTINE),
            "afterHash": git_sha256(&stamped(build_uuid(platform))),
        }
    })
}

/// A patch service where `linux` has a patched build and the patch of
/// darwin's build, which the gem patch's list names, is still being built.
async fn service_still_building_darwin() -> MockServer {
    service_of(UUID, &[(DARWIN, Some("pending_build")), (LINUX, None)], &[]).await
}

/// A patch service where the platforms of `patched` have a patched build
/// and those of `pass_through` are listed as upstream's own gem, which the
/// gem patch's registry serves.
async fn service(patched: &[&'static str], pass_through: &[&'static str]) -> MockServer {
    let granted: Vec<(&'static str, Option<&'static str>)> =
        patched.iter().map(|platform| (*platform, None)).collect();
    service_of(UUID, &granted, pass_through).await
}

/// [`service`] for the gem patch `uuid`, where the reference of the patch
/// of each patched build answers the status named beside its platform
/// (which is no grant), or a grant when none is named. The references and
/// the records (the gem patch's, and each granted platform patch's own)
/// are served on the organisation's routes and on the public proxy's
/// (`/patch/package`, `/patch/view/<uuid>`).
///
/// It answers as the patch service does: a reference names its package
/// without a platform, each patch has a grant token of its own, and a
/// patch serves its gem and its stub gemspec in files named after the gem
/// and its version alone.
async fn service_of(
    uuid: &'static str,
    patched: &[(&'static str, Option<&'static str>)],
    pass_through: &[&'static str],
) -> MockServer {
    // Hand the test's task back to the runtime once, which renews its tokio
    // cooperative budget. A `MockServer` verifies its mocks when it is
    // dropped, on a blocking executor of its own, and a task that has used
    // up its budget never gets through that. Every mount, every read of
    // the received requests and every server start spends some of it, and
    // a test that only runs child processes in between never yields by
    // itself.
    tokio::task::yield_now().await;
    let server = MockServer::start().await;
    let mut results = serde_json::Map::new();
    let mut gem_builds = Vec::new();
    for (platform, status) in patched {
        let own = build_uuid(platform);
        let (gem, gemspec) = (platform_gem(platform), stub(platform));
        gem_builds.push(serde_json::json!({
            "platform": platform, "gemChecksumSha256": sha256_hex(&gem), "patchUuid": own
        }));
        if let Some(status) = status {
            let unserved = serde_json::json!({ "status": status, "url": null, "artifacts": [] });
            results.insert(own.to_string(), unserved);
            continue;
        }
        let base = format!("/patch/gem/{NAME}/{VERSION}/tok-{platform}/{own}/{NAME}-{VERSION}");
        let mut artifacts = Vec::new();
        for (kind, ext, bytes) in [
            ("tarball", "gem", &gem),
            ("gem-stub-gemspec", "gemspec", &gemspec),
        ] {
            let route = format!("{base}.{ext}");
            artifacts.push(serde_json::json!({
                "kind": kind,
                "url": format!("{}{route}", server.uri()),
                "integrity": { "sha512": sri(bytes) }
            }));
            Mock::given(method("GET"))
                .and(wm_path(route))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.clone()))
                .mount(&server)
                .await;
        }
        results.insert(
            own.to_string(),
            serde_json::json!({
                "status": "granted",
                "purl": PURL,
                "artifacts": artifacts,
                "rebuiltFromUuid": uuid
            }),
        );
        for routes in [format!("/v0/orgs/{ORG}/patches"), "/patch".to_string()] {
            Mock::given(method("GET"))
                .and(wm_path(format!("{routes}/view/{own}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(build_view(platform)))
                .mount(&server)
                .await;
        }
    }
    for platform in pass_through {
        let gem = upstream_gem(platform);
        gem_builds.push(serde_json::json!({
            "platform": platform, "gemChecksumSha256": sha256_hex(&gem), "patchUuid": null
        }));
        Mock::given(method("GET"))
            .and(wm_path(upstream_route(uuid, platform)))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(gem))
            .mount(&server)
            .await;
    }
    gem_builds.sort_by_key(|build| build["platform"].as_str().map(str::to_string));
    let ruby_gem = make_gem(&[(LIB, &stamped(uuid))]);
    let ruby_url = format!(
        "{}/patch/gem/{NAME}/{VERSION}/tok/{uuid}/{NAME}-{VERSION}.gem",
        server.uri()
    );
    results.insert(
        uuid.to_string(),
        serde_json::json!({
            "status": "granted",
            "purl": PURL,
            "url": ruby_url,
            "artifacts": [{ "kind": "tarball", "url": ruby_url,
                            "integrity": { "sha512": sri(&ruby_gem) } }],
            "registryOverride": {
                "kind": "rubygems-compact-index",
                "indexUrl": format!("{}/patch-registry/gem/tok/{uuid}/s/4", server.uri()),
                "identifiers": {
                    "name": NAME, "version": VERSION,
                    "gemChecksumSha256": sha256_hex(&ruby_gem),
                    "gemBuilds": gem_builds
                }
            }
        }),
    );
    for routes in [format!("/v0/orgs/{ORG}/patches"), "/patch".to_string()] {
        let results = results.clone();
        Mock::given(method("POST"))
            .and(wm_path(format!("{routes}/package")))
            .respond_with(move |request: &wiremock::Request| {
                let asked: serde_json::Value =
                    serde_json::from_slice(&request.body).unwrap_or_default();
                let answered: serde_json::Map<String, serde_json::Value> = asked["uuids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|uuid| {
                        let uuid = uuid.as_str()?;
                        Some((uuid.to_string(), results.get(uuid)?.clone()))
                    })
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": answered }))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(wm_path(format!("{routes}/view/{uuid}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(patch_view_of(uuid)))
            .mount(&server)
            .await;
    }
    server
}

/// Whether `path` is a package reference route: the organisation's or the
/// public proxy's.
fn is_reference_route(path: &str) -> bool {
    path.ends_with("/patches/package") || path == "/patch/package"
}

/// The path of every request `server` received after its first `seen`
/// ones, in arrival order.
async fn request_paths(server: &MockServer, seen: usize) -> Vec<String> {
    let requests = server.received_requests().await.unwrap_or_default();
    let new = requests.iter().skip(seen);
    new.map(|request| request.url.path().to_string()).collect()
}

/// The uuids each package reference request named, in arrival order.
async fn reference_requests(server: &MockServer) -> Vec<Vec<String>> {
    let requests = server.received_requests().await.unwrap_or_default();
    requests
        .iter()
        .filter(|request| is_reference_route(request.url.path()))
        .map(|request| {
            let asked: serde_json::Value =
                serde_json::from_slice(&request.body).unwrap_or_default();
            let uuids = asked["uuids"].as_array().into_iter().flatten();
            uuids
                .filter_map(|uuid| Some(uuid.as_str()?.to_string()))
                .collect()
        })
        .collect()
}

/// The paths of the artifacts downloaded from `server`.
async fn downloads(server: &MockServer) -> Vec<String> {
    let requests = server.received_requests().await.unwrap_or_default();
    let mut paths: Vec<String> = requests
        .iter()
        .map(|request| request.url.path().to_string())
        .filter(|path| path.starts_with("/patch/gem/") || path.contains("/gems/"))
        .collect();
    paths.sort();
    paths
}

/// A Bundler project locking the gem as platform gems, with the manifest
/// record of the gem's patch and its staged after-blob.
fn write_project(root: &Path) {
    std::fs::write(root.join("Gemfile"), GEMFILE).unwrap();
    std::fs::write(root.join("Gemfile.lock"), lock()).unwrap();
    write_manifest(root, UUID);
}

/// The manifest record of the gem patch `uuid`, with its staged
/// after-blob.
fn write_manifest(root: &Path, uuid: &str) {
    let socket = root.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let view = patch_view();
    let manifest = serde_json::json!({
        "patches": {
            PURL: {
                "uuid": uuid,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": {
                    LIB: {
                        "beforeHash": git_sha256(PRISTINE),
                        "afterHash": git_sha256(&stamped(UUID)),
                    }
                },
                "vulnerabilities": view["vulnerabilities"],
                "description": view["description"],
                "license": "MIT",
                "tier": "free"
            }
        }
    });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let after = stamped(UUID);
    std::fs::write(socket.join("blobs").join(git_sha256(&after)), after).unwrap();
}

/// `socket-patch <args>` at `root` against the stand-in service, hermetic
/// (no ambient `SOCKET_*`, `BUNDLE_*` or gem home), as a member of the
/// organisation [`ORG`].
fn run(root: &Path, args: &[&str], api: &str) -> (i32, String, String) {
    run_as(
        root,
        args,
        api,
        &["--api-token", "fake-token", "--org", ORG],
    )
}

/// [`run`] with the failure points `failing` (`SOCKET_PATCH_FAILPOINT`):
/// each named step fails once, as a real fault there would.
fn run_failing(root: &Path, args: &[&str], api: &str, failing: &str) -> (i32, String, String) {
    run_in(root, args, api, &[("SOCKET_PATCH_FAILPOINT", failing)])
}

/// [`run`] with `env` set for the process.
fn run_in(root: &Path, args: &[&str], api: &str, env: &[(&str, &str)]) -> (i32, String, String) {
    run_with(
        root,
        args,
        api,
        &["--api-token", "fake-token", "--org", ORG],
        env,
    )
}

/// [`run`] with the `credentials` flags in place of a token and its
/// organisation.
fn run_as(root: &Path, args: &[&str], api: &str, credentials: &[&str]) -> (i32, String, String) {
    run_with(root, args, api, credentials, &[])
}

fn run_with(
    root: &Path,
    args: &[&str],
    api: &str,
    credentials: &[&str],
    env: &[(&str, &str)],
) -> (i32, String, String) {
    let mut cmd = hermetic::command(&binary());
    cmd.envs(env.iter().copied());
    hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Bundle]);
    cmd.env_remove("GEM_HOME").env_remove("GEM_PATH");
    crate::common::jvm_env::isolate_cli(&mut cmd);
    cmd.args(args)
        .args(["--api-url", api, "--proxy-url", api])
        .args(credentials)
        .current_dir(root);
    let out = cmd.output().expect("run socket-patch");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_json(root: &Path, args: &[&str], api: &str) -> (i32, serde_json::Value, String) {
    let (code, stdout, stderr) = run(root, args, api);
    let env: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("{args:?} must emit JSON: {e}\n{stdout}\n{stderr}"));
    (code, env, stderr)
}

const VENDOR: &[&str] = &["vendor", "--json", "--vendor-source", "service"];

/// The counted events of `env` with `action`, as `(purl, uuid, gemFix,
/// platform, errorCode)`.
fn gem_events<'a>(
    env: &'a serde_json::Value,
    action: &str,
) -> Vec<(&'a str, &'a str, &'a str, &'a str, &'a str)> {
    let text = |value: &'a serde_json::Value| value.as_str().unwrap_or_default();
    crate::common::envelope::events(env)
        .iter()
        .filter(|event| event["action"] == action)
        .map(|event| {
            (
                text(&event["purl"]),
                text(&event["uuid"]),
                text(&event["details"]["gemFix"]),
                text(&event["details"]["platform"]),
                text(&event["errorCode"]),
            )
        })
        .collect()
}

/// One event per platform gem, in lock order, each under its own patch.
fn per_platform_gem(
    code: &'static str,
) -> Vec<(
    String,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
)> {
    [DARWIN, LINUX]
        .into_iter()
        .map(|platform| {
            (
                format!("{PURL}?platform={platform}"),
                build_uuid(platform),
                UUID,
                platform,
                code,
            )
        })
        .collect()
}

fn assert_per_platform_gem(env: &serde_json::Value, action: &str, code: &'static str) {
    let got = gem_events(env, action);
    let got: Vec<(&str, &str, &str, &str, &str)> = got
        .into_iter()
        .filter(|event| !event.2.is_empty())
        .collect();
    let want = per_platform_gem(code);
    let want: Vec<(&str, &str, &str, &str, &str)> = want
        .iter()
        .map(|(purl, uuid, fix, platform, code)| (purl.as_str(), *uuid, *fix, *platform, *code))
        .collect();
    assert_eq!(got, want, "`{action}` events per platform gem: {env:#}");
}

fn tree(root: &Path, platform: &str) -> std::path::PathBuf {
    root.join(format!(
        ".socket/vendor/gem/{UUID}/{NAME}-{VERSION}/{platform}"
    ))
}

fn ledger(root: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(root.join(".socket/vendor/state.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Every locked platform has a patched build: one tree per platform from
/// that platform's own patch (one reference request for the gem's patch,
/// one for both platform patches together), the ledger records each tree's
/// patch and digests, and every run reports the gem as one package with
/// one counted event per platform gem: `applied`, then `already_vendored`
/// on a re-run, `verified` / `failed` under `--check`, and after a tree is
/// damaged a rebuild from the recorded patches alone. `vex` attests each
/// platform gem under its own patch, offline. `--revert` undoes it all.
#[tokio::test]
async fn a_platform_locked_gem_vendors_and_reports_per_platform_gem() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);

    // 1. Vendor.
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["applied"], 2, "{env:#}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    assert_per_platform_gem(&env, "applied", "");
    for platform in [DARWIN, LINUX] {
        assert_eq!(
            std::fs::read(tree(root, platform).join(LIB)).unwrap(),
            stamped(build_uuid(platform))
        );
        assert_eq!(
            std::fs::read(tree(root, platform).join(SO)).unwrap(),
            platform.as_bytes()
        );
        assert!(tree(root, platform)
            .join(format!("{NAME}.gemspec"))
            .is_file());
    }
    assert_eq!(
        reference_requests(&server).await,
        [
            vec![UUID.to_string()],
            vec![DARWIN_UUID.to_string(), LINUX_UUID.to_string()],
        ],
        "the gem patch's reference, then ONE request for the platform patches"
    );
    assert_eq!(
        downloads(&server).await.len(),
        4,
        "a gem and a stub per platform"
    );
    let lock_wired = std::fs::read_to_string(root.join("Gemfile.lock")).unwrap();
    assert!(
        lock_wired.starts_with(&format!(
            "PATH\n  remote: .socket/vendor/gem/{UUID}/{NAME}-{VERSION}\n  specs:\n    {NAME} \
             ({VERSION}-{DARWIN})\n    {NAME} ({VERSION}-{LINUX})\n"
        )),
        "{lock_wired}"
    );
    let state = ledger(root);
    let entry = &state["entries"][PURL];
    assert_eq!(entry["uuid"], UUID);
    assert_eq!(
        entry["gemBuilds"],
        serde_json::json!([
            { "platform": DARWIN, "uuid": DARWIN_UUID,
              "gemIntegrity": sri(&platform_gem(DARWIN)), "gemspecIntegrity": sri(&stub(DARWIN)),
              "files": build_files(DARWIN) },
            { "platform": LINUX, "uuid": LINUX_UUID,
              "gemIntegrity": sri(&platform_gem(LINUX)), "gemspecIntegrity": sri(&stub(LINUX)),
              "files": build_files(LINUX) }
        ])
    );

    // 2. An in-sync re-run: one package, one event per platform gem, and
    //    nothing asked of the service.
    let asked = server.received_requests().await.unwrap().len();
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["skipped"], 2, "{env:#}");
    assert_eq!(env["summary"]["applied"], 0, "{env:#}");
    assert_per_platform_gem(&env, "skipped", "already_vendored");
    let (code, stdout, stderr) = run(
        root,
        &["vendor", "--vendor-source", "service"],
        &server.uri(),
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("1 package is already vendored; nothing to do."),
        "the gem is one package:\n{stdout}\n{stderr}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        asked + 2,
        "each run asks for the gem patch's list, which names the builds the copy holds"
    );

    // 3. `vendor --check`: one verdict per platform gem.
    let (code, env, stderr) = run_json(root, &["vendor", "--check", "--json"], &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["verified"], 2, "{env:#}");
    assert_per_platform_gem(&env, "verified", "vendor_check_ok");

    // 4. `vex`, offline: each platform gem under its own patch, with the
    //    vulnerabilities of the gem patch's record; the gem's own patch is
    //    not what any statement names.
    let out = root.join("vex.json");
    let (code, stdout, stderr) = run(
        root,
        &[
            "vex",
            "--json",
            "--offline",
            "--product",
            "pkg:gem/app@1.0.0",
            "--output",
            out.to_str().unwrap(),
        ],
        &server.uri(),
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let statements = doc["statements"].as_array().expect("statements");
    assert_eq!(statements.len(), 1, "one vulnerability: {doc:#}");
    let statement = &statements[0];
    assert_eq!(statement["vulnerability"]["name"], GHSA);
    assert_eq!(statement["status"], "not_affected");
    let attested: Vec<&str> = statement["products"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|product| product["subcomponents"].as_array().into_iter().flatten())
        .filter_map(|component| component["@id"].as_str())
        .collect();
    for platform in [DARWIN, LINUX] {
        let purl = format!("{PURL}?platform={platform}");
        assert!(
            attested.contains(&purl.as_str()),
            "{platform}: {attested:?}"
        );
    }
    assert!(
        !attested.contains(&format!("{PURL}?platform=ruby").as_str()),
        "{attested:?}"
    );
    let impact = statement["impact_statement"].as_str().unwrap_or_default();
    for own in [DARWIN_UUID, LINUX_UUID] {
        let part = format!("Patched via Socket patch {own} (vendored)");
        assert!(impact.split("; ").any(|p| p == part), "{impact}");
    }
    assert!(!impact.contains(UUID), "{impact}");
    // The run's events name the gem's patch as the fix of each platform gem.
    let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("the vex envelope");
    let fixes: Vec<(&str, &str, &str)> = envelope["events"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|event| {
            let details = &event["details"];
            (
                event["action"].as_str().unwrap_or_default(),
                details["platform"].as_str().unwrap_or_default(),
                details["gemFix"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(
        fixes,
        [("verified", DARWIN, UUID), ("verified", LINUX, UUID)],
        "{envelope:#}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        asked + 2,
        "`vendor --check` and an offline `vex` ask nothing"
    );

    // 5. A damaged tree: the check fails per platform gem, and the next
    //    run rebuilds the copy. The gem patch's reference says which patch
    //    each platform's gem is (the ledger must name the same ones), then
    //    those patches are asked for in one request. The run then finds
    //    the restored copy in step by the list the restore read, which
    //    hands it on: the gem patch's reference is asked for once.
    std::fs::write(tree(root, LINUX).join(SO), b"another binary").unwrap();
    let (code, env, stderr) = run_json(root, &["vendor", "--check", "--json"], &server.uri());
    assert_eq!(code, 1, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["failed"], 2, "{env:#}");
    assert_per_platform_gem(&env, "failed", "vendor_check_failed");
    let before = reference_requests(&server).await.len();
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["rebuilt"], 1, "{env:#}");
    assert_per_platform_gem(&env, "skipped", "already_vendored");
    assert_eq!(
        reference_requests(&server).await[before..],
        [
            vec![UUID.to_string()],
            vec![DARWIN_UUID.to_string(), LINUX_UUID.to_string()],
        ]
    );
    assert_eq!(
        std::fs::read(tree(root, LINUX).join(SO)).unwrap(),
        LINUX.as_bytes()
    );

    // 5b. The ledger is committed data, and it does not choose what is
    //     unpacked: with the patch of the linux tree edited to another
    //     served patch, the damaged tree is not restored from it. `repair`,
    //     which restores a copy as it was vendored, refuses, downloads
    //     nothing and names the command that vendors the current build.
    //     That command does: a vendor run takes the copy from the list of
    //     the gem's fix, as for a list that moved, so the tree is the
    //     build the list names and the ledger names its patch again.
    let state_path = root.join(".socket/vendor/state.json");
    let honest = std::fs::read_to_string(&state_path).unwrap();
    std::fs::write(&state_path, honest.replace(LINUX_UUID, DARWIN_UUID)).unwrap();
    std::fs::write(tree(root, LINUX).join(SO), b"another binary").unwrap();
    // A dry run says what the wet run does. Both trees are patched in
    // the ledger and in the list, under another patch for one of them: the
    // copy is not in step, it would be vendored again.
    let dry = with(VENDOR_IT, &["--dry-run"]);
    let (code, stdout, stderr) = run(root, &dry, &server.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("Would vendor 1 package.") && !stdout.contains("already vendored"),
        "{stdout}\n{stderr}"
    );
    let fetched = downloads(&server).await.len();
    let repair = ["repair", "--download-only", "--json"];
    let (code, env, stderr) = run_json(root, &repair, &server.uri());
    assert_ne!(code, 0, "{env:#}\n{stderr}");
    // Said as what it is, a build that is no longer the one the fix
    // names, under its own code and with the commands that vendor the
    // current one: not as tampering, and not as a first vendoring.
    let said = env.to_string();
    assert!(
        said.contains("vendor_prebuilt_replaced")
            && said.contains("cannot be restored as it was vendored")
            && said.contains("the gem's fix now names patch")
            && said.contains(
                "Nothing was restored. Run `socket-patch scan --mode vendored`, which vendors \
                 what the patch service serves now"
            )
            && said.matches("`socket-patch ").count() == 1
            && !said.contains("rollback"),
        "{env:#}"
    );
    assert!(
        !said.contains("vendor_prebuilt_integrity_mismatch"),
        "{env:#}"
    );
    assert_eq!(
        downloads(&server).await.len(),
        fetched,
        "nothing is downloaded"
    );
    assert_eq!(
        std::fs::read(tree(root, LINUX).join(SO)).unwrap(),
        b"another binary",
        "nothing is unpacked"
    );
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    assert_eq!(
        std::fs::read(tree(root, LINUX).join(SO)).unwrap(),
        LINUX.as_bytes(),
        "the build the list names"
    );
    let ledger: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(
        ledger["entries"][PURL]["gemBuilds"][1]["uuid"], LINUX_UUID,
        "the ledger names the patch the tree came from: {ledger:#}"
    );
    let (code, env, stderr) = run_json(root, &["vendor", "--check", "--json"], &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");

    // 6. Revert.
    let (code, env, stderr) = run_json(root, &["vendor", "--revert", "--json"], &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile")).unwrap(),
        GEMFILE
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
        lock()
    );
    assert!(!root.join(".socket/vendor").exists());
}

/// A locked platform with no patched build, beside one that has one: the
/// gem is vendored. The patched platform gets its patched build's tree,
/// the other the tree of upstream's own gem, which the gem patch's
/// registry serves, with the gemspec that gem carries. The run counts the
/// patched build alone, reports the other as hosted mode does (the
/// advisory `gem_upstream_build_kept`, with no patch), and says which is
/// which in one line. A later run finds the copy in step, `vendor --check`
/// verifies it and finds a change to the upstream tree, `vex` attests the
/// patched build and states the other `affected`, and revert restores
/// both files byte for byte.
#[tokio::test]
async fn a_locked_platform_without_a_patched_build_gets_upstreams_gem() {
    let server = service(&[LINUX], &[DARWIN]).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let line = format!(
        "{NAME} {VERSION}: patched for {LINUX}; upstream gem kept for {DARWIN} (no patched build \
         yet)"
    );
    let kept =
        format!("the patch registry serves upstream's own gem for {DARWIN}: no patched build yet");
    let darwin_purl = format!("{PURL}?platform={DARWIN}");
    let linux_purl = format!("{PURL}?platform={LINUX}");
    // The events of the gem's trees: the patched build, counted, and the
    // advisory one of upstream's gem, which `summary` leaves out.
    let assert_trees = |env: &serde_json::Value, action: &str, code: &str| {
        let trees: Vec<&serde_json::Value> = env["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["details"]["gemFix"] == UUID)
            .filter(|event| event["errorCode"] != "vendor_prebuilt_downloaded")
            .collect();
        assert_eq!(trees.len(), 2, "{env:#}");
        let (upstream, patched) = (trees[0], trees[1]);
        assert_eq!(upstream["action"], "skipped", "{env:#}");
        assert_eq!(upstream["purl"], darwin_purl.as_str(), "{env:#}");
        assert_eq!(upstream["errorCode"], "gem_upstream_build_kept", "{env:#}");
        assert_eq!(upstream["reason"], kept.as_str(), "{env:#}");
        assert!(upstream.get("uuid").is_none(), "no patch: {upstream:#}");
        assert_eq!(upstream["details"]["platform"], DARWIN, "{env:#}");
        assert_eq!(patched["action"], action, "{env:#}");
        assert_eq!(patched["purl"], linux_purl.as_str(), "{env:#}");
        assert_eq!(patched["uuid"], LINUX_UUID, "{env:#}");
        let coded = patched["errorCode"].as_str().unwrap_or_default();
        assert_eq!(coded, code, "{env:#}");
    };

    // 1. A dry run says what the wet run does and writes nothing.
    let dry = with(VENDOR_IT, &["--dry-run"]);
    let (code, stdout, stderr) = run(root, &dry, &server.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("Would vendor 1 package."), "{stdout}");
    assert!(
        stdout.contains(&line.replace("patched for", "would be patched for")),
        "{stdout}"
    );
    assert_eq!(said_of_the_gem(&stderr), Vec::<&str>::new(), "{stderr}");
    assert_nothing_vendored(root);

    // 2. The wet run.
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["status"], "success", "{env:#}");
    assert_eq!(env["summary"]["applied"], 1, "{env:#}");
    assert_eq!(env["summary"]["skipped"], 0, "{env:#}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    assert_trees(&env, "applied", "");
    assert!(
        env["warnings"].as_array().is_none_or(Vec::is_empty),
        "{env:#}"
    );
    assert_eq!(
        std::fs::read(tree(root, LINUX).join(LIB)).unwrap(),
        stamped(LINUX_UUID)
    );
    assert_eq!(
        std::fs::read(tree(root, DARWIN).join(LIB)).unwrap(),
        PRISTINE
    );
    assert_eq!(
        std::fs::read(tree(root, DARWIN).join(SO)).unwrap(),
        format!("upstream's {DARWIN}").as_bytes()
    );
    assert_eq!(
        std::fs::read_to_string(tree(root, DARWIN).join(format!("{NAME}.gemspec"))).unwrap(),
        upstream_gemspec(DARWIN),
        "the gemspec upstream's gem carries"
    );
    let lock_wired = std::fs::read_to_string(root.join("Gemfile.lock")).unwrap();
    for platform in [DARWIN, LINUX] {
        let block = format!("PATH\n  remote: .socket/vendor/gem/{UUID}/{NAME}-{VERSION}\n");
        assert!(lock_wired.contains(&block), "{lock_wired}");
        assert!(
            lock_wired.contains(&format!("    {NAME} ({VERSION}-{platform})\n")),
            "{lock_wired}"
        );
    }
    // The requests: the gem patch's list, the reference of the one
    // patched build, its gem and stub, and upstream's gem from the gem
    // patch's registry. Nothing else is downloaded.
    assert_eq!(
        reference_requests(&server).await[2..],
        [vec![UUID.to_string()], vec![LINUX_UUID.to_string()]]
    );
    let base = format!("/patch/gem/{NAME}/{VERSION}/tok-{LINUX}/{LINUX_UUID}/{NAME}-{VERSION}");
    let wet = [
        format!("{base}.gem"),
        format!("{base}.gemspec"),
        upstream_route(UUID, DARWIN),
    ];
    // (The dry run of `vendor` downloads and verifies the same three.)
    let mut expected = [wet.clone(), wet].concat();
    expected.sort();
    assert_eq!(downloads(&server).await, expected);
    // The ledger: the tree of upstream's gem names no patch.
    let ledger: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join(".socket/vendor/state.json")).unwrap())
            .unwrap();
    let builds = &ledger["entries"][PURL]["gemBuilds"];
    assert_eq!(builds[0]["platform"], DARWIN, "{builds:#}");
    assert!(builds[0].get("uuid").is_none(), "{builds:#}");
    assert!(builds[0].get("files").is_none(), "{builds:#}");
    let sha256 = base64::engine::general_purpose::STANDARD
        .encode(sha2::Sha256::digest(upstream_gem(DARWIN)));
    assert_eq!(
        builds[0]["gemIntegrity"],
        format!("sha256-{sha256}").as_str()
    );
    assert_eq!(builds[1]["uuid"], LINUX_UUID, "{builds:#}");

    // 3. A later run: in step, one request (the list), the same line.
    let asked = server.received_requests().await.unwrap().len();
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["applied"], 0, "{env:#}");
    assert_eq!(env["summary"]["skipped"], 1, "{env:#}");
    assert_trees(&env, "skipped", "already_vendored");
    assert_eq!(server.received_requests().await.unwrap().len(), asked + 1);
    let (code, stdout, stderr) = run(root, VENDOR_IT, &server.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("1 package is already vendored; nothing to do."),
        "{stdout}"
    );
    assert!(stdout.contains(&line), "{stdout}");
    assert_eq!(said_of_the_gem(&stderr), Vec::<&str>::new(), "{stderr}");

    // 4. `vendor --check`: the patched tree verifies, the tree of
    //    upstream's gem is reported as such, and a change to it is found.
    let check = ["vendor", "--check", "--json"];
    let (code, env, stderr) = run_json(root, &check, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["verified"], 1, "{env:#}");
    assert_trees(&env, "verified", "vendor_check_ok");
    let binary = tree(root, DARWIN).join(SO);
    std::fs::write(&binary, b"not upstream's").unwrap();
    let (code, env, stderr) = run_json(root, &check, &server.uri());
    assert_eq!(code, 1, "{env:#}\n{stderr}");
    assert_eq!(
        env["summary"]["failed"], 2,
        "every tree of the copy: {env:#}"
    );
    std::fs::write(&binary, format!("upstream's {DARWIN}")).unwrap();
    let (code, env, stderr) = run_json(root, &check, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");

    // 5. `vex`, offline from the ledger: the patched build is attested
    //    under its own patch, and the build on upstream's gem is stated
    //    affected, with what changes that.
    let out = root.join("vex.json");
    let vex = [
        "vex",
        "--offline",
        "--json",
        "--product",
        "pkg:gem/app@1.0.0",
        "--output",
        out.to_str().unwrap(),
    ];
    let (code, env, stderr) = run_json(root, &vex, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    let status_of = |purl: &str| -> Vec<(String, String)> {
        let statements = doc["statements"].as_array().unwrap().iter();
        statements
            .filter(|statement| statement.to_string().contains(purl))
            .map(|statement| {
                let text = |key: &str| statement[key].as_str().unwrap_or_default().to_string();
                (text("status"), text("action_statement"))
            })
            .collect()
    };
    assert_eq!(
        status_of(&linux_purl),
        [("not_affected".to_string(), String::new())],
        "{doc:#}"
    );
    let affected = status_of(&darwin_purl);
    assert_eq!(affected.len(), 1, "{doc:#}");
    assert_eq!(affected[0].0, "affected", "{doc:#}");
    assert_eq!(
        affected[0].1,
        format!(
            "The vendored copy holds upstream's own gem for {DARWIN}: the patch registry had no \
             patched build of this gem for it when the copy was vendored, so an install on that \
             platform is without Socket patch {UUID}. Run `socket-patch scan --mode vendored` \
             again later: the copy takes the patched build once it is published."
        ),
        "{doc:#}"
    );
    let kept_events: Vec<&serde_json::Value> = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["errorCode"] == "gem_upstream_build_kept")
        .collect();
    assert_eq!(kept_events.len(), 1, "{env:#}");
    assert_eq!(kept_events[0]["purl"], darwin_purl.as_str(), "{env:#}");

    // 6. Revert.
    let (code, env, stderr) = run_json(root, &["vendor", "--revert", "--json"], &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile")).unwrap(),
        GEMFILE
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
        lock()
    );
    assert!(!root.join(".socket/vendor").exists());
}

/// The copy follows the builds the gem patch's registry lists. A later
/// run takes a patched build that was published since in place of
/// upstream's gem, and puts upstream's gem back where a patched build was
/// withdrawn: one line each, counted as hosted mode counts them, with no
/// warning, and a dry run says the same first. The Gemfile and the lock
/// stay as the first run left them.
#[tokio::test]
async fn a_later_run_follows_a_published_and_a_withdrawn_build() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let first = service(&[LINUX], &[DARWIN]).await;
    let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    let lock_wired = std::fs::read_to_string(root.join("Gemfile.lock")).unwrap();
    let darwin_lib = tree(root, DARWIN).join(LIB);
    let linux_lib = tree(root, LINUX).join(LIB);

    let steps: [(&[&'static str], &[&'static str], String); 2] = [
        // The darwin build is published.
        (
            &[DARWIN, LINUX],
            &[],
            format!("{NAME} {VERSION}: now also patched for {DARWIN}; already patched for {LINUX}"),
        ),
        // The linux build is withdrawn.
        (
            &[DARWIN],
            &[LINUX],
            format!(
                "{NAME} {VERSION}: patched for {DARWIN}; upstream gem back for {LINUX} (its \
                 patched build was withdrawn)"
            ),
        ),
    ];
    for (patched, pass_through, line) in steps {
        let server = service(patched, pass_through).await;
        let before = std::fs::read(&linux_lib).unwrap();
        let dry = with(VENDOR_IT, &["--dry-run"]);
        let (code, stdout, stderr) = run(root, &dry, &server.uri());
        assert_eq!(code, 0, "{stdout}\n{stderr}");
        let would = line
            .replace("now also patched", "would also be patched")
            .replace("gem back for", "gem would be back for");
        assert!(stdout.contains(&would), "{would}\n{stdout}");
        assert!(stdout.contains("Would vendor 1 package."), "{stdout}");
        assert_eq!(
            std::fs::read(&linux_lib).unwrap(),
            before,
            "a dry run writes nothing"
        );

        let (code, stdout, stderr) = run(root, VENDOR_IT, &server.uri());
        assert_eq!(code, 0, "{stdout}\n{stderr}");
        assert!(stdout.contains(&line), "{line}\n{stdout}");
        assert!(stdout.contains("Vendored 1 package."), "{stdout}");
        // Nothing on stderr but the note about this test's stand-in token.
        let said: Vec<&str> = stderr
            .lines()
            .filter(|l| !l.contains("--api-token") && !l.contains("fake-token"))
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert_eq!(said, Vec::<&str>::new(), "no warning: {stderr}");
        let is_patched = |platform: &str| patched.contains(&platform);
        for (lib, platform) in [(&darwin_lib, DARWIN), (&linux_lib, LINUX)] {
            let expected = match is_patched(platform) {
                true => stamped(build_uuid(platform)),
                false => PRISTINE.to_vec(),
            };
            assert_eq!(std::fs::read(lib).unwrap(), expected, "{platform}");
        }
        assert_eq!(
            std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
            lock_wired
        );
        let check = ["vendor", "--check", "--json"];
        let (code, env, stderr) = run_json(root, &check, &server.uri());
        assert_eq!(code, 0, "{env:#}\n{stderr}");

        // In step again: each patched build the copy holds, already
        // vendored.
        let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
        assert_eq!(code, 0, "{env:#}\n{stderr}");
        assert_eq!(env["summary"]["applied"], 0, "{env:#}");
        assert_eq!(env["summary"]["skipped"], patched.len(), "{env:#}");
    }

    // The JSON of a run that takes a published build: `applied` per
    // patched build, `newlyPatched` on the one it put in place.
    let server = service(&[DARWIN, LINUX], &[]).await;
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["applied"], 2, "{env:#}");
    assert_per_platform_gem(&env, "applied", "");
    let newly: Vec<&str> = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["details"]["newlyPatched"] == true)
        .filter_map(|event| event["details"]["platform"].as_str())
        .collect();
    assert_eq!(newly, [LINUX], "{env:#}");
    assert!(
        env["warnings"].as_array().is_none_or(Vec::is_empty),
        "{env:#}"
    );

    // Revert: both files as they were before the first run.
    let (code, env, stderr) = run_json(root, &["vendor", "--revert", "--json"], &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
        lock()
    );
    assert!(!root.join(".socket/vendor").exists());
}

/// Every regular file under `root`, by relative path.
fn snapshot(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// A copy that is damaged after the list of its fix moved is vendored
/// again from that list. The exact restore of the copy as it was vendored
/// is refused (the list names another build for a platform), and the run
/// goes on to what it does for an intact copy whose list moved, instead of
/// failing on every re-run until a rollback. Whichever tree is damaged:
/// the one of upstream's gem, or the patched one.
#[tokio::test]
async fn a_damaged_copy_is_vendored_from_the_list_once_the_list_moved() {
    for damaged in [DARWIN, LINUX] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_project(root);
        let first = service(&[LINUX], &[DARWIN]).await;
        let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
        assert_eq!(code, 0, "{env:#}\n{stderr}");
        let lock_wired = std::fs::read_to_string(root.join("Gemfile.lock")).unwrap();

        // The darwin build is published, and a tree of the copy is damaged.
        let server = service(&[DARWIN, LINUX], &[]).await;
        std::fs::write(tree(root, damaged).join(SO), b"damaged").unwrap();
        let check = ["vendor", "--check", "--json"];
        let (code, env, stderr) = run_json(root, &check, &server.uri());
        assert_eq!(code, 1, "{damaged}: {env:#}\n{stderr}");

        // A dry run says what the wet run does: it would vendor the copy
        // from the list, not download it again as it was. The refused
        // restore hands the list it read to the backend, so either run
        // asks for the fix's list once, and then for the patches it names.
        let one_list = [
            vec![UUID.to_string()],
            vec![DARWIN_UUID.to_string(), LINUX_UUID.to_string()],
        ];
        let before = snapshot(root);
        let asked = reference_requests(&server).await.len();
        let dry = with(VENDOR, &["--dry-run"]);
        let (code, env, stderr) = run_json(root, &dry, &server.uri());
        assert_eq!(code, 0, "{damaged}: {env:#}\n{stderr}");
        assert_eq!(
            reference_requests(&server).await[asked..],
            one_list,
            "{damaged}: the dry run"
        );
        assert_per_platform_gem(&env, "verified", "");
        assert_eq!(env["summary"]["verified"], 2, "{damaged}: {env:#}");
        assert!(
            !env.to_string().contains("wouldRedownload"),
            "{damaged}: {env:#}"
        );
        let newly: Vec<&str> = env["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["details"]["newlyPatched"] == true)
            .filter_map(|event| event["details"]["platform"].as_str())
            .collect();
        assert_eq!(newly, [DARWIN], "{damaged}: {env:#}");
        assert_eq!(
            snapshot(root),
            before,
            "{damaged}: a dry run writes nothing"
        );

        let asked = reference_requests(&server).await.len();
        let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
        assert_eq!(code, 0, "{damaged}: {env:#}\n{stderr}");
        assert_eq!(
            reference_requests(&server).await[asked..],
            one_list,
            "{damaged}: the wet run"
        );
        assert_eq!(env["status"], "success", "{damaged}: {env:#}");
        assert_eq!(env["summary"]["failed"], 0, "{damaged}: {env:#}");
        assert_eq!(env["summary"]["applied"], 2, "{damaged}: {env:#}");
        assert_per_platform_gem(&env, "applied", "");
        for platform in [DARWIN, LINUX] {
            assert_eq!(
                std::fs::read(tree(root, platform).join(LIB)).unwrap(),
                stamped(build_uuid(platform)),
                "{damaged}: {platform} is the build the list names"
            );
            assert_eq!(
                std::fs::read(tree(root, platform).join(SO)).unwrap(),
                platform.as_bytes(),
                "{damaged}: {platform}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
            lock_wired,
            "{damaged}"
        );
        let (code, env, stderr) = run_json(root, &check, &server.uri());
        assert_eq!(code, 0, "{damaged}: {env:#}\n{stderr}");
        let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
        assert_eq!(code, 0, "{damaged}: {env:#}\n{stderr}");
        assert_per_platform_gem(&env, "skipped", "already_vendored");
    }
}

/// An intact copy is never made worse, and a run never fails because of
/// something it could have left alone. The list of the gem's fix names a
/// patched build for a platform the copy holds upstream's gem for, and
/// that build cannot be vendored (its gem is not the one its patch
/// states). Every file of the project stays byte for byte what it was, the
/// run exits 0 and counts the copy as it counts one in step, and one line
/// says that the copy could not be brought in step and stays in force. A
/// dry run says the same.
#[tokio::test]
async fn an_intact_copy_stays_in_force_when_its_list_cannot_be_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let first = service(&[LINUX], &[DARWIN]).await;
    let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    let before = snapshot(root);

    let server = service(&[DARWIN, LINUX], &[]).await;
    let gem =
        format!("/patch/gem/{NAME}/{VERSION}/tok-{DARWIN}/{DARWIN_UUID}/{NAME}-{VERSION}.gem");
    Mock::given(method("GET"))
        .and(wm_path(gem))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"not the gem".to_vec()))
        .with_priority(1)
        .mount(&server)
        .await;
    let note = format!(
        "{NAME}@{VERSION} could not be brought in step with the builds the patch registry lists ("
    );
    // The git metadata of the uuid dir is not part of the copy: the wet
    // run puts back a file of it that is gone, the dry run writes nothing.
    let gitattributes = root.join(format!(".socket/vendor/gem/{UUID}/.gitattributes"));
    for flags in [&["--dry-run"][..], &[]] {
        let dry_run = !flags.is_empty();
        // (Gone since the dry run, which wrote nothing, for the wet one.)
        let _ = std::fs::remove_file(&gitattributes);
        let mut before = before.clone();
        if dry_run {
            let rel = gitattributes.strip_prefix(root).unwrap();
            before
                .remove(&rel.to_string_lossy().into_owned())
                .expect("the file");
        }
        let args = with(VENDOR, flags);
        let (code, env, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{env:#}\n{stderr}");
        assert_eq!(env["status"], "success", "{args:?}\n{env:#}");
        for (count, n) in [
            ("failed", 0),
            ("applied", 0),
            ("verified", 0),
            ("skipped", 1),
        ] {
            assert_eq!(
                env["summary"][count], n,
                "{args:?} summary.{count}: {env:#}"
            );
        }
        let events = env["events"].as_array().unwrap();
        let of = |code: &str| -> Vec<&serde_json::Value> {
            let coded = events.iter().filter(|event| event["errorCode"] == code);
            coded.collect()
        };
        let notes = of("vendor_gem_list_not_followed");
        let [said] = notes.as_slice() else {
            panic!("{args:?}: one line: {env:#}");
        };
        let reason = said["reason"].as_str().unwrap_or_default();
        assert!(
            reason.starts_with(&note)
                && reason.ends_with("); its vendored copy stays in force as it is."),
            "{args:?}: {reason}"
        );
        assert_eq!(of("already_vendored").len(), 1, "{args:?}: {env:#}");
        assert_eq!(of("gem_upstream_build_kept").len(), 1, "{args:?}: {env:#}");
        assert_eq!(
            snapshot(root),
            before,
            "{args:?}: every file, byte for byte"
        );
        assert_eq!(gitattributes.exists(), !dry_run, "{args:?}");
    }

    // For a person: the copy is already vendored, the line of the gem as
    // the copy holds it, and the note. No error and no warning.
    let (code, stdout, stderr) = run(root, VENDOR_IT, &server.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("1 package is already vendored; nothing to do."),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "{NAME} {VERSION}: patched for {LINUX}; upstream gem kept for {DARWIN} (no patched \
             build yet)"
        )),
        "{stdout}"
    );
    let said: Vec<&str> = stderr
        .lines()
        .filter(|l| !l.contains("--api-token") && !l.contains("fake-token"))
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert!(
        matches!(said.as_slice(), [line] if line.starts_with(&format!("Note: {note}"))),
        "one note, no error and no warning:\n{stderr}"
    );
    assert_eq!(snapshot(root), before);
    let check = ["vendor", "--check", "--json"];
    let (code, env, stderr) = run_json(root, &check, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
}

/// A run that could not vendor an intact copy again says that the copy
/// stays in force only when it still stands. One failure happens after
/// the copy was changed, and is a failure the user sees (exit 1, the
/// error, no word of a copy in force): the stage cannot be moved into
/// place and the copy that was moved aside cannot be moved back, so the
/// lock names a path that holds nothing (the old copy is kept beside it).
/// The next run vendors the copy again from the list, as for any damaged
/// copy.
#[tokio::test]
async fn a_copy_changed_by_a_failed_rebuild_is_not_said_to_stay_in_force() {
    let copy = format!(".socket/vendor/gem/{UUID}/{NAME}-{VERSION}");
    let failing = "vendor_swap_stage~fail,vendor_swap_restore~fail";
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let first = service(&[LINUX], &[DARWIN]).await;
    let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    let ledger = std::fs::read(root.join(".socket/vendor/state.json")).unwrap();

    // The darwin build is published: the list moved.
    let server = service(&[DARWIN, LINUX], &[]).await;
    let (code, stdout, stderr) = run_failing(root, VENDOR_IT, &server.uri(), failing);
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.contains("Error:")
            && stderr.contains("failpoint `vendor_swap_stage` injected an error"),
        "{stderr}"
    );
    let said = format!("{stdout}\n{stderr}");
    assert!(
        !said.contains("stays in force") && !said.contains("already vendored"),
        "the copy is not in force as it was:\n{said}"
    );
    assert!(stdout.contains("1 failed"), "{stdout}");
    assert_eq!(
        std::fs::read(root.join(".socket/vendor/state.json")).unwrap(),
        ledger,
        "the ledger is as it was"
    );
    // The path the lock names holds nothing; the old copy is beside it.
    assert!(!root.join(&copy).exists());
    assert!(root.join(format!("{copy}.socket-old")).exists());
    let check = ["vendor", "--check", "--json"];
    let (code, env, stderr) = run_json(root, &check, &server.uri());
    assert_eq!(code, 1, "{env:#}\n{stderr}");

    // The next run: vendored again from the list.
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    for platform in [DARWIN, LINUX] {
        assert_eq!(
            std::fs::read(tree(root, platform).join(LIB)).unwrap(),
            stamped(build_uuid(platform)),
            "{platform}"
        );
    }
    assert!(!root.join(format!("{copy}.socket-old")).exists());
    let (code, env, stderr) = run_json(root, &check, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
}

/// The git metadata of the uuid directory is not part of the copy: it is
/// written once the new trees are in place, and a write that fails (a
/// directory stands where the file belongs) is a warning, never a
/// failure. The run exits 0 with the trees the list names in place and
/// the ledger recording them, says the warning every backend gives for
/// ignore rules it could not vouch for, and says nothing of a copy that
/// stays as it was.
#[tokio::test]
async fn metadata_that_cannot_be_written_is_a_warning_and_the_copy_is_vendored() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let first = service(&[LINUX], &[DARWIN]).await;
    let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    let gitattributes = root.join(format!(".socket/vendor/gem/{UUID}/.gitattributes"));
    std::fs::remove_file(&gitattributes).unwrap();
    std::fs::create_dir(&gitattributes).unwrap();
    std::fs::write(gitattributes.join("in the way"), b"").unwrap();

    // The darwin build is published: the list moved.
    let server = service(&[DARWIN, LINUX], &[]).await;
    let (code, stdout, stderr) = run(root, VENDOR_IT, &server.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("Vendored 1 package.")
            && stdout.contains(&format!(
                "{NAME} {VERSION}: now also patched for {DARWIN}; already patched for {LINUX}"
            )),
        "{stdout}"
    );
    assert!(
        stderr.contains(&format!(
            "Warning: could not write `.socket/vendor/gem/{UUID}/.gitignore` and \
             `.socket/vendor/gem/{UUID}/.gitattributes` ("
        )) && stderr.contains("make those two files writable and run this again"),
        "{stderr}"
    );
    let said = format!("{stdout}\n{stderr}");
    assert!(
        !said.contains("Error:") && !said.contains("stays in force") && !said.contains("failed"),
        "{said}"
    );
    for platform in [DARWIN, LINUX] {
        assert_eq!(
            std::fs::read(tree(root, platform).join(LIB)).unwrap(),
            stamped(build_uuid(platform)),
            "{platform}"
        );
    }
    let recorded = &ledger(root)["entries"][PURL]["gemBuilds"];
    let patches: Vec<&str> = recorded
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|built| built["uuid"].as_str())
        .collect();
    assert_eq!(patches, [DARWIN_UUID, LINUX_UUID], "{recorded:#}");
    let check = ["vendor", "--check", "--json"];
    let (code, env, stderr) = run_json(root, &check, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
}

/// `git <args>` in `root`, which must succeed.
fn git(root: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?}");
}

/// A project that is a git work tree whose own rules ignore compiled
/// binaries (`*.so`), as stock templates do. `None` without git.
fn git_project_ignoring_binaries() -> Option<tempfile::TempDir> {
    let tmp = tempfile::tempdir().unwrap();
    let init = std::process::Command::new("git")
        .arg("-C")
        .arg(tmp.path())
        .args(["init", "-q"])
        .status();
    if !init.is_ok_and(|status| status.success()) {
        return None;
    }
    write_project(tmp.path());
    std::fs::write(tmp.path().join(".gitignore"), "*.so\n").unwrap();
    Some(tmp)
}

/// Put a directory where the uuid directory's `.gitignore` belongs, so
/// that no run can write that file.
fn obstruct_gitignore(root: &Path) {
    let gitignore = root.join(format!(".socket/vendor/gem/{UUID}/.gitignore"));
    let _ = std::fs::remove_file(&gitignore);
    std::fs::create_dir_all(gitignore.join("in the way")).unwrap();
}

/// Whether a run's summary says it vendored the gem, or would.
fn says_it_vendors(stdout: &str) -> bool {
    stdout.contains("Vendored 1 package.") || stdout.contains("Would vendor 1 package.")
}

/// What a run says of a copy git would not commit because the uuid
/// directory's own ignore rules could not be written.
fn assert_refused_for_unwritten_metadata(said: &str) {
    let cause = format!(
        "`.socket/vendor/gem/{UUID}/.gitignore` and `.socket/vendor/gem/{UUID}/.gitattributes`, \
         which keep such a rule off it, could not be written ("
    );
    assert!(
        said.contains("git would not commit the vendored artifact at")
            && said.contains(&cause)
            && said.contains("make those two files writable and vendor again"),
        "{said}"
    );
}

/// Git is asked whether it would commit a copy only where trees are about
/// to be placed, before they are moved in, and a dry run asks the same. A
/// refusal leaves what is on disk as it was: a first vendor writes
/// nothing, an intact copy whose list moved stays in force with the
/// refusal as the reason, and a damaged copy is not restored. A copy that
/// is already there asks git nothing. Here a project rule ignores the
/// binaries (`*.so`) and the uuid directory's `.gitignore`, which keeps
/// such a rule off them, cannot be written.
#[tokio::test]
async fn a_copy_git_would_not_commit_is_refused_before_its_trees_are_placed() {
    let check = ["vendor", "--check", "--json"];
    let failed_with = |env: &serde_json::Value, code: &str| -> String {
        let failed = env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|event| event["action"] == "failed" && event["errorCode"] == code);
        let failed = failed.unwrap_or_else(|| panic!("a failed `{code}` event: {env:#}"));
        failed["error"].as_str().unwrap_or_default().to_string()
    };
    let dry = with(VENDOR, &["--dry-run"]);

    // 1. A first vendor, dry and wet: refused, and nothing is written.
    let Some(project) = git_project_ignoring_binaries() else {
        return; // no git, nothing to commit
    };
    let root = project.path();
    let lock_before = std::fs::read_to_string(root.join("Gemfile.lock")).unwrap();
    let first = service(&[LINUX], &[DARWIN]).await;
    obstruct_gitignore(root);
    let before = snapshot(root);
    let (code, env, stderr) = run_json(root, &dry, &first.uri());
    assert_eq!(code, 1, "{env:#}\n{stderr}");
    assert_refused_for_unwritten_metadata(&failed_with(&env, "vendor_artifact_gitignored"));
    assert_eq!(snapshot(root), before, "a dry run writes nothing");
    let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
    assert_eq!(code, 1, "{env:#}\n{stderr}");
    assert_refused_for_unwritten_metadata(&failed_with(&env, "vendor_artifact_gitignored"));
    assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
        lock_before
    );
    // (The refused copy was removed whole, with what stood in its way.)
    obstruct_gitignore(root);
    let (code, _stdout, stderr) = run(root, VENDOR_IT, &first.uri());
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("Error:"), "{stderr}");
    assert_refused_for_unwritten_metadata(&stderr);

    // The copy vendored, then its `.gitignore` made unwritable.
    let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    obstruct_gitignore(root);
    let vendored = snapshot(root);
    let warning = format!("Warning: could not write `.socket/vendor/gem/{UUID}/.gitignore` and");

    // 2. In step: git is asked nothing. The copy stands, and the run says
    //    what it could not write.
    let (code, stdout, stderr) = run(root, VENDOR_IT, &first.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("1 package is already vendored; nothing to do."),
        "{stdout}"
    );
    assert!(
        stderr.contains(&warning) && !stderr.contains("Error:"),
        "{stderr}"
    );
    assert_eq!(snapshot(root), vendored, "in step");

    // 3. A build the list names is not served yet: the copy stays in
    //    force, and the skip's line ends with the same.
    let building = service_still_building_darwin().await;
    let (code, stdout, stderr) = run(root, VENDOR_IT, &building.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stderr.contains("its vendored copy stays in force as it is. Also: could not write `"),
        "{stderr}"
    );
    assert_eq!(snapshot(root), vendored, "a pending build");

    // 4. The list moved: the intact copy stays in force, byte for byte,
    //    dry and wet, and the note names the rule and the cause.
    let moved = service(&[DARWIN, LINUX], &[]).await;
    for args in [with(VENDOR_IT, &["--dry-run"]), VENDOR_IT.to_vec()] {
        let (code, stdout, stderr) = run(root, &args, &moved.uri());
        assert_eq!(code, 0, "{args:?}: {stdout}\n{stderr}");
        let notes: Vec<&str> = stderr.lines().filter(|l| l.starts_with("Note:")).collect();
        assert!(
            matches!(notes.as_slice(), [note] if note.starts_with(&format!(
                "Note: {NAME}@{VERSION} could not be brought in step with the builds the patch \
                 registry lists (git would not commit the vendored artifact at"
            )) && note.contains(".gitignore:1:*.so")
                && note.ends_with("its vendored copy stays in force as it is.")),
            "{args:?}: {stderr}"
        );
        assert_refused_for_unwritten_metadata(&stderr);
        assert!(
            !stderr.contains("Error:") && !says_it_vendors(&stdout),
            "{args:?}: {stdout}\n{stderr}"
        );
        assert_eq!(snapshot(root), vendored, "{args:?}");
    }
    let (code, env, stderr) = run_json(root, &check, &moved.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");

    // 5. A damaged tree: neither `repair` nor a vendor run moves in trees
    //    git would not commit, and the copy is as it was.
    std::fs::write(tree(root, LINUX).join(SO), b"damaged").unwrap();
    let damaged = snapshot(root);
    for restore in [&["repair", "--download-only", "--json"][..], VENDOR] {
        let (code, env, stderr) = run_json(root, restore, &first.uri());
        assert_ne!(code, 0, "{restore:?}: {env:#}\n{stderr}");
        assert_refused_for_unwritten_metadata(&env.to_string());
        assert!(
            env.to_string().contains("vendor_artifact_gitignored"),
            "{restore:?}: {env:#}"
        );
        assert_eq!(
            snapshot(root),
            damaged,
            "{restore:?}: the copy is as it was"
        );
    }
}

/// An intact copy that is committed, whose list moves while a project
/// rule would keep a new file out of the commit (one that excludes the
/// vendored directory, added since): the copy is byte for byte what it
/// was, the run ends as it does for an intact copy, and one note names
/// the rule. A dry run says the same.
#[tokio::test]
async fn a_committed_copy_stays_as_it_is_when_a_rule_would_ignore_what_its_list_names() {
    let Some(project) = git_project_ignoring_binaries() else {
        return; // no git, nothing to commit
    };
    let root = project.path();
    let first = service(&[LINUX], &[DARWIN]).await;
    let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    git(root, &["add", "-f", "."]);
    // No maintenance after the commit: git runs it detached, and its lock
    // file under `.git` would come and go while the tree is snapshotted.
    git(
        root,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "commit",
            "-q",
            "-m",
            "vendor",
        ],
    );
    std::fs::write(root.join(".gitignore"), "*.so\n/.socket/vendor/gem/\n").unwrap();
    let committed = snapshot(root);

    let moved = service(&[DARWIN, LINUX], &[]).await;
    for args in [with(VENDOR_IT, &["--dry-run"]), VENDOR_IT.to_vec()] {
        let (code, stdout, stderr) = run(root, &args, &moved.uri());
        assert_eq!(code, 0, "{args:?}: {stdout}\n{stderr}");
        let notes: Vec<&str> = stderr.lines().filter(|l| l.starts_with("Note:")).collect();
        assert!(
            matches!(notes.as_slice(), [note] if note.starts_with(&format!(
                "Note: {NAME}@{VERSION} could not be brought in step with the builds the patch \
                 registry lists (git would not commit the vendored artifact at"
            )) && note.contains(".gitignore:2:/.socket/vendor/gem/")
                && note.ends_with("its vendored copy stays in force as it is.")),
            "{args:?}: {stderr}"
        );
        let warned = stderr
            .lines()
            .any(|l| l.starts_with("Warning:") && !l.contains("--api-token"));
        assert!(
            !stderr.contains("Error:") && !warned && !says_it_vendors(&stdout),
            "{args:?}: {stdout}\n{stderr}"
        );
        assert_eq!(snapshot(root), committed, "{args:?}: byte for byte");
    }
    let (code, env, stderr) = run_json(root, VENDOR, &moved.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    assert_eq!(env["summary"]["applied"], 0, "{env:#}");
    let check = ["vendor", "--check", "--json"];
    let (code, env, stderr) = run_json(root, &check, &moved.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
}

/// A project that was exported without its `.git` into a directory an
/// outer repository ignores (an artifact in `build/` of a CI workspace).
/// The gem's backend asks git nothing about a copy in step, so it adds
/// no refusal there: a scan's dry run finds the copy `already_vendored`
/// and exits 0. A wet scan still refuses such a project before it looks
/// at any package, as it does on the base branch and in 5.1.0, by the
/// run's own ledger check (`vendor_artifact_gitignored` for
/// `.socket/vendor`, by the outer rule): git would commit neither the
/// ledger nor the copy from there. What is pinned here is that the
/// refusal is that one, and not one of the gem's.
#[tokio::test]
async fn a_project_in_an_ignored_directory_of_an_outer_repository_is_refused_by_the_run_alone() {
    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), &target).unwrap();
            }
        }
    }
    let scan = with(SCAN_IT, &["--json"]);
    let server = service(&[DARWIN, LINUX], &[]).await;
    mount_search(&server).await;
    let made = fresh_project(SCAN_IT);
    let (code, env, stderr) = run_json(made.path(), &scan, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_per_platform_gem(&env, "applied", "");

    let outer = tempfile::tempdir().unwrap();
    let init = std::process::Command::new("git")
        .arg("-C")
        .arg(outer.path())
        .args(["init", "-q"])
        .status();
    if !init.is_ok_and(|status| status.success()) {
        return; // no git, nothing to ask
    }
    std::fs::write(outer.path().join(".gitignore"), "build/\n").unwrap();
    let root = outer.path().join("build/app");
    copy_tree(made.path(), &root);
    let exported = snapshot(&root);

    let dry = with(SCAN_IT, &["--json", "--dry-run"]);
    let (code, env, stderr) = run_json(&root, &dry, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_per_platform_gem(&env, "skipped", "already_vendored");
    assert!(
        !env.to_string().contains("vendor_artifact_gitignored"),
        "{env:#}"
    );
    assert_eq!(snapshot(&root), exported, "the dry run");

    let (code, env, stderr) = run_json(&root, &scan, &server.uri());
    assert_eq!(code, 1, "{env:#}\n{stderr}");
    assert_eq!(env["status"], "error", "{env:#}");
    assert_eq!(
        env["error"]["code"], "vendor_artifact_gitignored",
        "{env:#}"
    );
    let message = env["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.starts_with(
            "git would not commit the vendored artifact at .socket/vendor (.gitignore:1:build/"
        ),
        "the run's own check, of the vendor directory: {message}"
    );
    assert!(
        env["events"].as_array().is_some_and(Vec::is_empty),
        "no package was looked at: {env:#}"
    );
    assert_eq!(snapshot(&root), exported);
}

/// A run that finds a copy in step starts git for its own ledger check
/// and for nothing else: the copy asks git nothing. A run that is about
/// to place trees asks, and never with the index. Counted with a `git`
/// first on `PATH` that logs each call and hands it on.
#[cfg(unix)]
#[tokio::test]
async fn a_copy_in_step_asks_git_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(project) = git_project_ignoring_binaries() else {
        return; // no git, nothing to count
    };
    let root = project.path();
    let first = service(&[LINUX], &[DARWIN]).await;
    let (code, env, stderr) = run_json(root, VENDOR, &first.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");

    let path = std::env::var("PATH").unwrap_or_default();
    let real = std::env::split_paths(&path)
        .map(|dir| dir.join("git"))
        .find(|git| git.is_file())
        .expect("git on PATH");
    let shim = tempfile::tempdir().unwrap();
    let log = shim.path().join("calls.log");
    let script = format!(
        "#!/bin/sh\necho \"$@\" >> '{}'\nexec '{}' \"$@\"\n",
        log.display(),
        real.display()
    );
    let git_shim = shim.path().join("git");
    std::fs::write(&git_shim, script).unwrap();
    std::fs::set_permissions(&git_shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    let shimmed = format!("{}:{path}", shim.path().display());
    let calls = || std::fs::read_to_string(&log).unwrap_or_default();
    // What every vendored run asks of git, whatever it finds: whether the
    // vendor directory and its ledger would be committed.
    let ledger_check = "-C . rev-parse --is-inside-work-tree\n-C . check-ignore -v -z --stdin\n";

    // In step, wet and dry.
    for args in [VENDOR_IT.to_vec(), with(VENDOR_IT, &["--dry-run"])] {
        let _ = std::fs::remove_file(&log);
        let (code, stdout, stderr) = run_in(root, &args, &first.uri(), &[("PATH", &shimmed)]);
        assert_eq!(code, 0, "{args:?}: {stdout}\n{stderr}");
        assert!(stdout.contains("already vendored"), "{args:?}: {stdout}");
        assert_eq!(
            calls(),
            ledger_check,
            "{args:?}: the run's ledger check, and nothing for the copy"
        );
    }

    // The list moved: trees are about to be placed, so git is asked about
    // them, dry and wet alike and never with its index.
    let moved = service(&[DARWIN, LINUX], &[]).await;
    let mut asked_each = Vec::new();
    for args in [with(VENDOR_IT, &["--dry-run"]), VENDOR_IT.to_vec()] {
        let _ = std::fs::remove_file(&log);
        let (code, stdout, stderr) = run_in(root, &args, &moved.uri(), &[("PATH", &shimmed)]);
        assert_eq!(code, 0, "{args:?}: {stdout}\n{stderr}");
        assert!(says_it_vendors(&stdout), "{args:?}: {stdout}");
        let asked = calls();
        let about_the_copy = asked.strip_prefix(ledger_check).unwrap_or_default();
        assert_eq!(
            about_the_copy,
            "-C . rev-parse --is-inside-work-tree\n-C . check-ignore -v -z --stdin --no-index\n",
            "{args:?}: one question about the trees, without the index: {asked}"
        );
        asked_each.push(asked);
    }
    assert_eq!(
        asked_each[0], asked_each[1],
        "a dry run asks what the wet run asks"
    );
}

/// The same paths with no rule that ignores the copy: the files that
/// could not be written are a warning, never a failure, on each of them,
/// said once per run. A skip, which carries no warning, ends its line
/// with it.
#[tokio::test]
async fn unwritable_metadata_is_a_warning_on_every_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let warning = format!(
        "Warning: could not write `.socket/vendor/gem/{UUID}/.gitignore` and \
         `.socket/vendor/gem/{UUID}/.gitattributes` ("
    );
    let warned_once = |stderr: &str| stderr.matches(warning.as_str()).count() == 1;
    let first = service(&[LINUX], &[DARWIN]).await;

    // A first vendor.
    obstruct_gitignore(root);
    let (code, stdout, stderr) = run(root, VENDOR_IT, &first.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("Vendored 1 package."), "{stdout}");
    assert!(
        warned_once(&stderr) && !stderr.contains("Error:"),
        "{stderr}"
    );
    let check = ["vendor", "--check", "--json"];
    let (code, env, stderr) = run_json(root, &check, &first.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");

    // In step.
    let (code, stdout, stderr) = run(root, VENDOR_IT, &first.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("1 package is already vendored; nothing to do."),
        "{stdout}"
    );
    assert!(warned_once(&stderr), "{stderr}");

    // A build the list names is not served yet: the skip's line ends
    // with it.
    let building = service_still_building_darwin().await;
    let (code, stdout, stderr) = run(root, VENDOR_IT, &building.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stderr.contains("its vendored copy stays in force as it is. Also: could not write `")
            && stderr.contains("make those two files writable and run this again."),
        "{stderr}"
    );

    // A damaged tree, restored by a vendor run and by `repair`: the
    // warning is said once, though the run finishes the copy twice.
    std::fs::write(tree(root, LINUX).join(SO), b"damaged").unwrap();
    let (code, stdout, stderr) = run(root, VENDOR_IT, &first.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(warned_once(&stderr), "{stderr}");
    assert_eq!(
        std::fs::read(tree(root, LINUX).join(SO)).unwrap(),
        LINUX.as_bytes()
    );
    std::fs::write(tree(root, LINUX).join(SO), b"damaged").unwrap();
    let (code, stdout, stderr) = run(root, &["repair", "--download-only"], &first.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(warned_once(&stderr), "{stdout}\n{stderr}");

    // The list moved.
    let moved = service(&[DARWIN, LINUX], &[]).await;
    let (code, stdout, stderr) = run(root, VENDOR_IT, &moved.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("Vendored 1 package."), "{stdout}");
    assert!(warned_once(&stderr), "{stderr}");
}

/// A manifest record for the purl of a platform gem at that build's own
/// patch, beside the vendored entry (what a record of the build fetched
/// by its uuid leaves): `vex` attests that build from the committed tree
/// all the same, online and offline, and names the vendored copy as what
/// patches it.
#[tokio::test]
async fn a_manifest_record_of_a_builds_own_patch_leaves_the_build_attested_from_the_tree() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");

    let manifest_path = root.join(".socket/manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let view = build_view(LINUX);
    manifest["patches"][format!("{PURL}?platform={LINUX}")] = serde_json::json!({
        "uuid": LINUX_UUID,
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": build_files(LINUX),
        "vulnerabilities": view["vulnerabilities"],
        "description": view["description"],
        "license": "MIT",
        "tier": "free"
    });
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let out = root.join("vex.json");
    for offline in [true, false] {
        let _ = std::fs::remove_file(&out);
        let mut args = vec!["vex", "--product", "pkg:gem/app@1.0.0", "--output"];
        args.push(out.to_str().unwrap());
        if offline {
            args.push("--offline");
        }
        let (code, stdout, stderr) = run(root, &args, &server.uri());
        assert_eq!(code, 0, "offline {offline}: {stdout}\n{stderr}");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let statements = doc["statements"].as_array().expect("statements");
        assert_eq!(statements.len(), 1, "offline {offline}: {doc:#}");
        let statement = &statements[0];
        assert_eq!(statement["status"], "not_affected", "{doc:#}");
        let attested: Vec<&str> = statement["products"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|product| product["subcomponents"].as_array().into_iter().flatten())
            .filter_map(|component| component["@id"].as_str())
            .collect();
        for platform in [DARWIN, LINUX] {
            let purl = format!("{PURL}?platform={platform}");
            assert!(
                attested.contains(&purl.as_str()),
                "offline {offline}: {platform}: {attested:?}"
            );
        }
        let impact = statement["impact_statement"].as_str().unwrap_or_default();
        for own in [DARWIN_UUID, LINUX_UUID] {
            let part = format!("Patched via Socket patch {own} (vendored)");
            assert!(
                impact.split("; ").any(|p| p == part),
                "offline {offline}: {impact}"
            );
        }
    }
}

/// No locked platform has a patched build: the gem is not vendored, the
/// run exits 0 with nothing written and nothing downloaded, and says so in
/// one plain line (a counted benign skip in `--json`).
#[tokio::test]
async fn a_gem_with_no_patched_build_for_any_locked_platform_is_one_line_and_no_failure() {
    let server = service(&[], &[DARWIN, LINUX]).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let line =
        format!("{NAME}@{VERSION} is not vendored: no patched build yet for {DARWIN} and {LINUX}.");

    let (code, stdout, stderr) = run(
        root,
        &["vendor", "--vendor-source", "service"],
        &server.uri(),
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    // All of stderr but the note about this test's stand-in API token.
    let said: Vec<&str> = stderr
        .lines()
        .filter(|l| !l.contains("--api-token") && !l.contains("fake-token"))
        .collect();
    assert_eq!(said, [line.as_str()], "one line, no warning:\n{stderr}");
    assert!(
        stdout.contains("Vendored 0 packages; 1 skipped."),
        "{stdout}"
    );

    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["status"], "success", "{env:#}");
    assert_eq!(env["summary"]["applied"], 0, "{env:#}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    assert_eq!(env["summary"]["skipped"], 1, "{env:#}");
    let skipped = gem_events(&env, "skipped");
    assert_eq!(
        skipped,
        [(PURL, "", "", "", "vendor_prebuilt_platform_pending")],
        "{env:#}"
    );
    assert_eq!(env["events"][0]["reason"], line.as_str());

    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile")).unwrap(),
        GEMFILE
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
        lock()
    );
    assert!(!root.join(".socket/vendor").exists(), "nothing is written");
    assert_eq!(downloads(&server).await, Vec::<String>::new());
    assert_eq!(
        reference_requests(&server).await,
        [vec![UUID.to_string()], vec![UUID.to_string()]],
        "each run asks for the gem patch's reference and nothing else"
    );
}

/// Ledger entries a development build wrote still read. An entry whose
/// `gemBuilds` items carry fields this build does not know checks as if
/// they were not there. An entry that has the key `gemPlatforms` in place
/// of `gemBuilds` (the platforms of its copy, with no patch named for
/// their trees) reads with the key ignored: a run says of it what it says
/// of the same ledger without the key. `vendor --revert` and `rollback`
/// need nothing the key held: each restores the Gemfile and the lock byte
/// for byte from the originals the entry records, and removes the copy.
#[tokio::test]
async fn ledger_entries_of_development_builds_still_read_and_revert() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("project");
    std::fs::create_dir(root).unwrap();
    write_project(root);
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    let state_path = root.join(".socket/vendor/state.json");
    let current = ledger(root);
    let check = |state: &serde_json::Value| {
        std::fs::write(&state_path, serde_json::to_vec_pretty(state).unwrap()).unwrap();
        run_json(root, &["vendor", "--check", "--json"], &server.uri())
    };

    // Items with unknown fields.
    let mut extended = current.clone();
    for item in extended["entries"][PURL]["gemBuilds"]
        .as_array_mut()
        .unwrap()
    {
        let item = item.as_object_mut().unwrap();
        item.insert("rebuiltFromUuid".into(), serde_json::json!(UUID));
        item.insert(
            "record".into(),
            serde_json::json!({ "uuid": UUID, "files": {} }),
        );
    }
    let (code, env, stderr) = check(&extended);
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_per_platform_gem(&env, "verified", "vendor_check_ok");

    // The key `gemPlatforms` in place of `gemBuilds`: the ledger reads,
    // and the run is the one over the ledger without the key.
    let mut without_key = current.clone();
    let entry = without_key["entries"][PURL].as_object_mut().unwrap();
    assert!(entry.remove("gemBuilds").is_some());
    let mut with_key = without_key.clone();
    let entry = with_key["entries"][PURL].as_object_mut().unwrap();
    entry.insert("gemPlatforms".into(), serde_json::json!([DARWIN, LINUX]));
    let (plain_code, plain, _) = check(&without_key);
    let (code, env, stderr) = check(&with_key);
    assert!(
        env["error"].is_null(),
        "the ledger reads: {env:#}\n{stderr}"
    );
    assert_eq!((code, &env), (plain_code, &plain), "the key is ignored");

    // Each way to unvendor the gem, over that ledger.
    let unvendor: [&[&str]; 2] = [&["vendor", "--revert", "--json"], &["rollback", "--json"]];
    for command in unvendor {
        let copy = tmp.path().join(command[0]);
        crate::common::fs_tree::copy_tree(root, &copy);
        let (code, env, stderr) = run_json(&copy, command, &server.uri());
        assert_eq!(code, 0, "{command:?}\n{env:#}\n{stderr}");
        assert_eq!(
            std::fs::read_to_string(copy.join("Gemfile")).unwrap(),
            GEMFILE,
            "{command:?}"
        );
        assert_eq!(
            std::fs::read_to_string(copy.join("Gemfile.lock")).unwrap(),
            lock(),
            "{command:?}"
        );
        assert!(!copy.join(".socket/vendor/gem").exists(), "{command:?}");
    }
}

/// The hosted pair of the project: the gem pinned to the gem patch's
/// registry (a snapshot URL), every platform entry in its section.
fn write_hosted_project(root: &Path) -> (String, String) {
    let registry =
        format!("https://patch.socket.dev/patch-registry/gem/11111111-1111-4111-8111-111111111111/{UUID}/s/4/");
    let gemfile = format!(
        "source \"https://rubygems.org\"\n\ngem \"{NAME}\", \"{VERSION}\", source: \"{registry}\"\n"
    );
    let lock = format!(
        "GEM\n  remote: {registry}\n  specs:\n    {NAME} ({VERSION}-{DARWIN})\n    {NAME} \
         ({VERSION}-{LINUX})\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  \
         {DARWIN}\n  {LINUX}\n\nDEPENDENCIES\n  {NAME} (= {VERSION})!\n\nBUNDLED WITH\n   2.5.22\n"
    );
    std::fs::write(root.join("Gemfile"), &gemfile).unwrap();
    std::fs::write(root.join("Gemfile.lock"), &lock).unwrap();
    (gemfile, lock)
}

/// An eject (`vendor` over a hosted lock) of a gem while the patch of one
/// locked platform's build is still being built cannot vendor it: the
/// eject is refused whole, the reason names the platform, and the lock
/// stays hosted, byte for byte.
#[tokio::test]
async fn an_eject_of_a_gem_with_a_build_still_being_built_is_refused_whole() {
    let server = service_still_building_darwin().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (gemfile, lock) = write_hosted_project(root);

    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 1, "{env:#}\n{stderr}");
    assert_eq!(env["error"]["code"], "eject_refused", "{env:#}");
    let failed = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["action"] == "failed")
        .unwrap_or_else(|| panic!("a failed event: {env:#}"));
    assert_eq!(
        failed["errorCode"], "vendor_prebuilt_required",
        "{failed:#}"
    );
    assert_eq!(
        failed["error"],
        format!(
            "{NAME}@{VERSION} is not vendored: no patched build yet for {DARWIN} ({LINUX} has \
             one). Vendored mode needs a gem, patched or upstream's own, for every locked \
             platform; the gem stays hosted."
        )
        .as_str(),
        "{failed:#}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile")).unwrap(),
        gemfile
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
        lock
    );
    assert!(!root.join(".socket/vendor").exists());
    assert_eq!(downloads(&server).await, Vec::<String>::new());
}

/// The same hosted gem once every locked platform has a patched build:
/// the eject vendors it, one tree per platform, under the gem's patch.
#[tokio::test]
async fn an_eject_of_a_hosted_platform_gem_vendors_every_platform() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_hosted_project(root);

    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_per_platform_gem(&env, "applied", "");
    for platform in [DARWIN, LINUX] {
        assert_eq!(
            std::fs::read(tree(root, platform).join(LIB)).unwrap(),
            stamped(build_uuid(platform))
        );
    }
    let lock = std::fs::read_to_string(root.join("Gemfile.lock")).unwrap();
    assert!(
        lock.starts_with(&format!(
            "PATH\n  remote: .socket/vendor/gem/{UUID}/{NAME}-{VERSION}\n"
        )),
        "{lock}"
    );
    assert!(!lock.contains("patch-registry"), "{lock}");
}

/// What a package search returns for the gem: the patch of the gem itself
/// and, beside it, the patch of each platform gem. Only the gem's own
/// patch has a view to download.
async fn mount_search(server: &MockServer) {
    let offers = [
        (UUID, format!("{PURL}?platform=ruby")),
        (DARWIN_UUID, format!("{PURL}?platform={DARWIN}")),
        (LINUX_UUID, format!("{PURL}?platform={LINUX}")),
    ];
    let batch: Vec<serde_json::Value> = offers
        .iter()
        .map(|(uuid, purl)| {
            serde_json::json!({
                "uuid": uuid, "purl": purl, "tier": "free", "cveIds": [CVE],
                "ghsaIds": [GHSA], "severity": "high", "title": "a synthetic vulnerability"
            })
        })
        .collect();
    Mock::given(method("POST"))
        .and(wm_path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{ "purl": PURL, "patches": batch }],
            "canAccessPaidPatches": true,
        })))
        .mount(server)
        .await;
    let view = patch_view();
    let found: Vec<serde_json::Value> = offers
        .iter()
        .map(|(uuid, purl)| {
            serde_json::json!({
                "uuid": uuid, "purl": purl, "publishedAt": "2026-01-01T00:00:00Z",
                "description": "synthetic", "license": "MIT", "tier": "free",
                "vulnerabilities": view["vulnerabilities"]
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": found,
            "canAccessPaidPatches": true,
        })))
        .mount(server)
        .await;
}

/// Install the darwin platform gem of the project the way `bundle install
/// --path vendor/bundle` leaves it, and return its directory.
fn install_darwin_gem(root: &Path) -> std::path::PathBuf {
    let leaf = format!("{NAME}-{VERSION}-{DARWIN}");
    let bundle = root.join("vendor").join("bundle");
    let gem_dir = bundle.join("gems").join(&leaf);
    std::fs::create_dir_all(gem_dir.join("lib").join(NAME)).unwrap();
    std::fs::write(gem_dir.join(LIB), PRISTINE).unwrap();
    std::fs::write(gem_dir.join(SO), DARWIN.as_bytes()).unwrap();
    std::fs::create_dir_all(bundle.join("specifications")).unwrap();
    std::fs::write(
        bundle
            .join("specifications")
            .join(format!("{leaf}.gemspec")),
        stub(DARWIN),
    )
    .unwrap();
    gem_dir
}

/// `scan --mode vendored` over a project whose installed copy of the gem
/// is one platform's gem, with a package search that returns the patches
/// of the platform gems beside the gem's own. The gem is vendored through
/// its own patch alone, as one tree per locked platform: the platform
/// gems' patches are no packages of their own (no download of their
/// records, no failure), and the installed copy, which is one platform's
/// at most, does not decide what is vendored.
#[tokio::test]
async fn a_vendored_scan_takes_the_gem_through_its_own_patch_alone() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    mount_search(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("Gemfile"), GEMFILE).unwrap();
    std::fs::write(root.join("Gemfile.lock"), lock()).unwrap();
    let gem_dir = install_darwin_gem(root);

    let (code, env, stderr) = run_json(
        root,
        &["scan", "--json", "--mode", "vendored", "--yes"],
        &server.uri(),
    );
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    assert_per_platform_gem(&env, "applied", "");
    for platform in [DARWIN, LINUX] {
        assert_eq!(
            std::fs::read(tree(root, platform).join(LIB)).unwrap(),
            stamped(build_uuid(platform))
        );
    }
    // Nothing is said of a platform gem's patch but the tree vendored from
    // it. Its record is read once, to check that tree against.
    for event in env["events"].as_array().unwrap() {
        let own = [DARWIN_UUID, LINUX_UUID].contains(&event["uuid"].as_str().unwrap_or_default());
        assert!(
            !own || event["details"]["gemFix"] == UUID,
            "a platform gem's patch as a package of its own: {event:#}"
        );
    }
    let requests = server.received_requests().await.unwrap();
    let views: Vec<&str> = requests
        .iter()
        .map(|request| request.url.path())
        .filter(|path| path.contains("/patches/view/"))
        .collect();
    let of = |uuid: &str| views.iter().filter(|path| path.ends_with(uuid)).count();
    assert!(of(UUID) > 0, "the gem's own record is downloaded");
    assert_eq!(
        (of(DARWIN_UUID), of(LINUX_UUID)),
        (1, 1),
        "each platform gem's own record is read once: {views:?}"
    );
    assert_eq!(
        std::fs::read(gem_dir.join(LIB)).unwrap(),
        PRISTINE,
        "the installed copy is not touched"
    );
}

const SCAN: &[&str] = &["scan", "--json", "--mode", "vendored", "--yes"];

/// `scan --mode vendored` over a lock that pins the gem hosted takes it
/// over once every locked platform has a patched build: the upstream entry
/// is restored and the gem vendored, one tree per platform.
#[tokio::test]
async fn a_vendored_scan_takes_over_a_hosted_platform_gem() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    mount_search(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_hosted_project(root);
    install_darwin_gem(root);

    let (code, env, stderr) = run_json(root, SCAN, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_per_platform_gem(&env, "applied", "");
    let lock = std::fs::read_to_string(root.join("Gemfile.lock")).unwrap();
    assert!(
        lock.starts_with(&format!(
            "PATH\n  remote: .socket/vendor/gem/{UUID}/{NAME}-{VERSION}\n"
        )),
        "{lock}"
    );
    assert!(!lock.contains("patch-registry"), "{lock}");
}

/// The same takeover while the registry serves upstream's own gem for one
/// locked platform: the gem is vendored all the same, with the patched
/// build's tree for the one platform and upstream's gem for the other, as
/// the hosted lock installed them. The scan's dry run says so first, and
/// an eject (`vendor` over the hosted lock) vendors the same.
#[tokio::test]
async fn a_takeover_of_a_hosted_gem_with_upstreams_gem_for_a_platform_vendors_both() {
    for command in [SCAN_IT, VENDOR_IT] {
        let server = service(&[LINUX], &[DARWIN]).await;
        mount_search(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (_, hosted_lock) = write_hosted_project(root);
        if command[0] == "scan" {
            install_darwin_gem(root);
        }
        let line = format!(
            "{NAME} {VERSION}: patched for {LINUX}; upstream gem kept for {DARWIN} (no patched \
             build yet)"
        );

        let dry = with(command, &["--dry-run"]);
        let (code, stdout, stderr) = run(root, &dry, &server.uri());
        assert_eq!(code, 0, "{dry:?}\n{stdout}\n{stderr}");
        // (An eject's dry run names the packages it would eject and asks
        // the patch service nothing.)
        if command[0] == "scan" {
            let would = line.replace("patched for", "would be patched for");
            assert!(stdout.contains(&would), "{dry:?}\n{stdout}\n{stderr}");
        }
        assert_eq!(
            std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
            hosted_lock
        );
        assert!(!root.join(".socket/vendor/gem").exists());

        let (code, stdout, stderr) = run(root, command, &server.uri());
        assert_eq!(code, 0, "{command:?}\n{stdout}\n{stderr}");
        assert!(stdout.contains(&line), "{command:?}\n{stdout}\n{stderr}");
        let lock = std::fs::read_to_string(root.join("Gemfile.lock")).unwrap();
        assert!(
            lock.starts_with(&format!(
                "PATH\n  remote: .socket/vendor/gem/{UUID}/{NAME}-{VERSION}\n"
            )),
            "{lock}"
        );
        assert!(!lock.contains("patch-registry"), "{lock}");
        assert_eq!(
            std::fs::read(tree(root, LINUX).join(LIB)).unwrap(),
            stamped(LINUX_UUID)
        );
        assert_eq!(
            std::fs::read(tree(root, DARWIN).join(LIB)).unwrap(),
            PRISTINE
        );
        let check = ["vendor", "--check", "--json"];
        let (code, env, stderr) = run_json(root, &check, &server.uri());
        assert_eq!(code, 0, "{env:#}\n{stderr}");
    }
}

/// The same takeover while the patch of one locked platform's build is
/// still being built: the gem is not vendored and stays hosted, byte for
/// byte, the run does not fail, and its one line says the pin stays.
#[tokio::test]
async fn a_vendored_scan_leaves_a_hosted_gem_with_a_build_still_being_built_hosted() {
    let server = service_still_building_darwin().await;
    mount_search(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (gemfile, lock) = write_hosted_project(root);
    install_darwin_gem(root);

    let (code, env, stderr) = run_json(root, SCAN, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    assert_eq!(env["summary"]["applied"], 0, "{env:#}");
    let skipped = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["errorCode"] == "vendor_prebuilt_platform_pending")
        .unwrap_or_else(|| panic!("the pending skip: {env:#}"));
    assert_eq!(skipped["action"], "skipped", "{skipped:#}");
    assert_eq!(
        skipped["reason"],
        format!(
            "{NAME}@{VERSION} is not vendored: no patched build yet for {DARWIN} ({LINUX} has \
             one). Vendored mode needs a gem, patched or upstream's own, for every locked \
             platform; the gem stays hosted."
        )
        .as_str(),
        "{skipped:#}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile")).unwrap(),
        gemfile
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
        lock
    );
    assert!(!root.join(".socket/vendor/gem").exists());
    assert_eq!(downloads(&server).await, Vec::<String>::new());
}

/// `get <purl> --mode vendored` for the gem: the search returns the
/// patches of its platform gems beside its own, and the gem is vendored
/// through its own patch alone, one tree per locked platform, with
/// nothing downloaded or reported for the others as packages.
#[tokio::test]
async fn a_vendored_get_takes_the_gem_through_its_own_patch_alone() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    mount_search(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("Gemfile"), GEMFILE).unwrap();
    std::fs::write(root.join("Gemfile.lock"), lock()).unwrap();

    let (code, env, stderr) = run_json(
        root,
        &["get", PURL, "--json", "--mode", "vendored", "--yes"],
        &server.uri(),
    );
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    assert_eq!(env["summary"]["failed"], 0, "{env:#}");
    assert_per_platform_gem(&env, "applied", "");
    for platform in [DARWIN, LINUX] {
        assert_eq!(
            std::fs::read(tree(root, platform).join(LIB)).unwrap(),
            stamped(build_uuid(platform))
        );
    }
    let requests = server.received_requests().await.unwrap();
    let views: Vec<&str> = requests
        .iter()
        .map(|request| request.url.path())
        .filter(|path| path.contains("/patches/view/"))
        .collect();
    let of = |uuid: &str| views.iter().filter(|path| path.ends_with(uuid)).count();
    assert!(of(UUID) > 0, "the gem's own record is downloaded");
    assert_eq!(
        (of(DARWIN_UUID), of(LINUX_UUID)),
        (1, 1),
        "each platform gem's own record is read once: {views:?}"
    );
}

/// The commands that vendor the gem, as a person runs them.
const VENDOR_IT: &[&str] = &["vendor", "--vendor-source", "service"];
const SCAN_IT: &[&str] = &["scan", "--mode", "vendored", "--yes"];
const GET_IT: &[&str] = &["get", PURL, "--mode", "vendored", "--yes"];

/// `command` with `more` appended.
fn with<'a>(command: &[&'a str], more: &[&'a str]) -> Vec<&'a str> {
    command.iter().chain(more).copied().collect()
}

/// A project for `command` with nothing vendored: `vendor` takes the patch
/// from the manifest record, `scan` finds the gem installed and `get` is
/// told it.
fn fresh_project(command: &[&str]) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    match command[0] {
        "vendor" => write_project(root),
        other => {
            std::fs::write(root.join("Gemfile"), GEMFILE).unwrap();
            std::fs::write(root.join("Gemfile.lock"), lock()).unwrap();
            if other == "scan" {
                install_darwin_gem(root);
            }
        }
    }
    tmp
}

/// The Gemfile and the lock are as [`fresh_project`] wrote them, and no
/// vendored artifact or ledger exists.
fn assert_nothing_vendored(root: &Path) {
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile")).unwrap(),
        GEMFILE
    );
    assert_eq!(
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
        lock()
    );
    assert!(!root.join(".socket/vendor").exists(), "nothing is written");
}

/// The lines of `stderr` that name the gem.
fn said_of_the_gem(stderr: &str) -> Vec<&str> {
    stderr.lines().filter(|line| line.contains(NAME)).collect()
}

/// The references a run asks for when every locked platform is named a
/// patch: the gem patch's, then the platform patches' in one request.
fn both_references(uuid: &str) -> [Vec<String>; 2] {
    [
        vec![uuid.to_string()],
        vec![DARWIN_UUID.to_string(), LINUX_UUID.to_string()],
    ]
}

/// `env` is a run that left the gem alone as the one counted, benign skip
/// of a gem with a locked platform that has no patched build, worded
/// `line`.
fn assert_pending_skip(env: &serde_json::Value, line: &str) {
    assert_eq!(env["status"], "success", "{env:#}");
    for (count, n) in [
        ("skipped", 1),
        ("applied", 0),
        ("verified", 0),
        ("failed", 0),
    ] {
        assert_eq!(env["summary"][count], n, "summary.{count}: {env:#}");
    }
    let skipped: Vec<&serde_json::Value> = crate::common::envelope::events(env)
        .iter()
        .filter(|event| event["action"] == "skipped")
        .collect();
    assert_eq!(skipped.len(), 1, "{env:#}");
    assert_eq!(
        skipped[0]["errorCode"], "vendor_prebuilt_platform_pending",
        "{env:#}"
    );
    assert_eq!(skipped[0]["reason"], line, "{env:#}");
}

/// Every way to run `command` over a fresh project against `server`, a
/// dry run and a wet run, for a person and as `--json`, leaves the gem
/// alone with the one `line` on stderr and the same counted benign skip:
/// exit 0, no "would vendor", nothing written and nothing downloaded. Each
/// of the four runs asks for `references` and nothing else.
async fn assert_dry_and_wet_runs_skip_alike(
    server: &MockServer,
    command: &[&str],
    line: &str,
    references: &[Vec<String>],
) {
    let project = fresh_project(command);
    let root = project.path();
    let would = match command[0] {
        "vendor" => "Would vendor 0 packages; 1 skipped.",
        _ => {
            "[dry-run] Would download and vendor 0 of 1 patch (1 would be skipped). No changes \
             made."
        }
    };
    for (dry_run, summary) in [(true, would), (false, "Vendored 0 packages; 1 skipped.")] {
        let flags: &[&str] = if dry_run { &["--dry-run"] } else { &[] };
        let args = with(command, flags);
        let (code, stdout, stderr) = run(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{stdout}\n{stderr}");
        assert_eq!(said_of_the_gem(&stderr), [line], "{args:?}\n{stderr}");
        assert!(stdout.contains(summary), "{args:?}\n{stdout}");
        assert_nothing_vendored(root);

        let args = with(&args, &["--json"]);
        let (code, env, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{env:#}\n{stderr}");
        assert_eq!(env["dryRun"], dry_run, "{env:#}");
        assert_pending_skip(&env, line);
        assert_nothing_vendored(root);
    }
    assert_eq!(
        reference_requests(server).await,
        [references, references, references, references].concat(),
        "{command:?}: each run's requests"
    );
    assert_eq!(downloads(server).await, Vec::<String>::new(), "{command:?}");
}

/// Every dry run of a gem with a patched build of every locked platform
/// says what the wet run does: it would vendor the gem, reported once per
/// platform gem under that gem's own patch (`verified`, where the wet run
/// reports `applied`), one package for a person, and nothing is written.
/// `scan` and `get` ask for the references the wet run asks for and
/// download nothing; `vendor --dry-run` goes on to download and verify the
/// gems, as it does for every package.
#[tokio::test]
async fn every_dry_run_previews_a_fully_patched_gem_once_per_platform_gem() {
    for command in [VENDOR_IT, SCAN_IT, GET_IT] {
        let server = service(&[DARWIN, LINUX], &[]).await;
        mount_search(&server).await;
        let project = fresh_project(command);
        let root = project.path();

        let args = with(command, &["--dry-run", "--json"]);
        let (code, dry, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{dry:#}\n{stderr}");
        assert_eq!(dry["status"], "success", "{dry:#}");
        assert_per_platform_gem(&dry, "verified", "");
        for (count, n) in [
            ("verified", 2),
            ("applied", 0),
            ("skipped", 0),
            ("failed", 0),
        ] {
            assert_eq!(dry["summary"][count], n, "summary.{count}: {dry:#}");
        }
        assert_eq!(
            reference_requests(&server).await,
            both_references(UUID),
            "{command:?}: the wet run's reference requests"
        );
        let downloaded = downloads(&server).await.len();
        match command[0] {
            "vendor" => assert_eq!(downloaded, 4, "a gem and a stub per platform, verified"),
            _ => assert_eq!(downloaded, 0, "{command:?} downloads nothing"),
        }
        assert_nothing_vendored(root);

        let args = with(command, &["--dry-run"]);
        let (code, stdout, stderr) = run(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{stdout}\n{stderr}");
        let would = match command[0] {
            "vendor" => "Would vendor 1 package.",
            _ => "[dry-run] Would download and vendor 1 patch. No changes made.",
        };
        assert!(stdout.contains(would), "{args:?}\n{stdout}");
        assert_eq!(said_of_the_gem(&stderr), Vec::<&str>::new(), "{stderr}");
        assert_nothing_vendored(root);

        let args = with(command, &["--json"]);
        let (code, wet, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{wet:#}\n{stderr}");
        assert_per_platform_gem(&wet, "applied", "");
        assert_eq!(wet["summary"]["applied"], 2, "{wet:#}");
        assert_eq!(
            gem_events(&dry, "verified"),
            gem_events(&wet, "applied"),
            "{command:?}: the dry run names the platform gems the wet run vendors"
        );
        for platform in [DARWIN, LINUX] {
            assert_eq!(
                std::fs::read(tree(root, platform).join(LIB)).unwrap(),
                stamped(build_uuid(platform))
            );
        }
    }
}

/// The requests of `paths` to a package reference route.
fn reference_routes(paths: &[String]) -> Vec<&str> {
    let paths = paths.iter().map(String::as_str);
    paths.filter(|path| is_reference_route(path)).collect()
}

/// `get --mode vendored --dry-run` asks the patch service about a gem
/// locked as platform gems through the API client the run already has.
/// With a token and no `--org`, the run asks once which organisation the
/// token belongs to, and the preview asks for the references on that
/// organisation's route: the dry run makes the lookup and the reference
/// requests the wet run makes, on the same routes, and no second lookup.
#[tokio::test]
async fn a_vendored_get_dry_run_asks_through_the_runs_own_api_client() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    mount_search(&server).await;
    Mock::given(method("GET"))
        .and(wm_path("/v0/organizations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "organizations": { "org-1": {
                "id": "org-1", "name": "Test", "image": null, "plan": "free", "slug": ORG
            }}
        })))
        .mount(&server)
        .await;
    let project = fresh_project(GET_IT);
    let root = project.path();
    let org_route = format!("/v0/orgs/{ORG}/patches/package");

    for (flags, action) in [
        (&["--dry-run", "--json"][..], "verified"),
        (&["--json"], "applied"),
    ] {
        let seen = server.received_requests().await.unwrap_or_default().len();
        let args = with(GET_IT, flags);
        let token = ["--api-token", "fake-token"];
        let (code, stdout, stderr) = run_as(root, &args, &server.uri(), &token);
        assert_eq!(code, 0, "{args:?}\n{stdout}\n{stderr}");
        let env: serde_json::Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("{args:?} must emit JSON: {e}\n{stdout}\n{stderr}"));
        assert_per_platform_gem(&env, action, "");

        let paths = request_paths(&server, seen).await;
        let lookups = paths.iter().filter(|path| *path == "/v0/organizations");
        assert_eq!(lookups.count(), 1, "{args:?}: one lookup: {paths:?}");
        assert_eq!(
            reference_routes(&paths),
            [org_route.as_str(), org_route.as_str()],
            "{args:?}: the gem patch's reference, then the platform patches': {paths:?}"
        );
        let of_the_proxy =
            |path: &&String| path.starts_with("/patch/") && !path.starts_with("/patch/gem/");
        assert_eq!(
            paths.iter().filter(of_the_proxy).count(),
            0,
            "{args:?}: nothing is asked of the public proxy: {paths:?}"
        );
    }
}

/// A run whose token the organisation's API refuses falls back to the
/// public proxy once, when it fetches the patch it was given by UUID, and
/// stays there. The preview of `get --mode vendored --dry-run` asks
/// through that client: its references go to the proxy, as the wet run's
/// do, and it says what the wet run then does. The one request either run
/// makes of the organisation's API is the one that was refused.
#[tokio::test]
async fn a_vendored_get_dry_run_follows_the_runs_fallback_to_the_public_proxy() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    Mock::given(wiremock::matchers::path_regex("^/v0/orgs/"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
        .with_priority(1)
        .mount(&server)
        .await;
    let project = fresh_project(GET_IT);
    let root = project.path();
    let refused = format!("/v0/orgs/{ORG}/patches/view/{UUID}");
    let get_by_uuid = ["get", UUID, "--mode", "vendored", "--yes", "--json"];

    for (flags, action) in [(&["--dry-run"][..], "verified"), (&[], "applied")] {
        let seen = server.received_requests().await.unwrap_or_default().len();
        let args = with(&get_by_uuid, flags);
        let (code, env, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{env:#}\n{stderr}");
        assert_per_platform_gem(&env, action, "");

        let paths = request_paths(&server, seen).await;
        let of_the_org: Vec<&str> = paths
            .iter()
            .map(String::as_str)
            .filter(|path| path.starts_with("/v0/"))
            .collect();
        assert_eq!(of_the_org, [refused.as_str()], "{args:?}: {paths:?}");
        assert_eq!(
            reference_routes(&paths),
            ["/patch/package", "/patch/package"],
            "{args:?}: the references are asked of the proxy: {paths:?}"
        );
    }
}

/// Every dry run of a gem none of whose locked platforms has a patched
/// build says what the wet run says, and neither claims to vendor it: the
/// gem patch's reference lists upstream's own gem for each platform, so
/// that one request is all a run makes.
#[tokio::test]
async fn every_dry_run_says_the_wet_runs_line_for_a_gem_with_no_patched_build() {
    let line =
        format!("{NAME}@{VERSION} is not vendored: no patched build yet for {DARWIN} and {LINUX}.");
    for command in [VENDOR_IT, SCAN_IT, GET_IT] {
        let server = service(&[], &[DARWIN, LINUX]).await;
        mount_search(&server).await;
        assert_dry_and_wet_runs_skip_alike(&server, command, &line, &[vec![UUID.to_string()]])
            .await;
    }
}

/// Every dry run of a gem with a patched build for one locked platform and
/// upstream's own gem for the other says what the wet run does: it would
/// vendor the gem, with the one line that says which platform is patched,
/// the patched build `verified` where the wet run reports `applied`, and
/// the advisory event of the build on upstream's gem in both. `scan` and
/// `get` ask for the references the wet run asks for and download nothing.
#[tokio::test]
async fn every_dry_run_previews_a_gem_with_upstreams_gem_for_a_platform() {
    let line = format!(
        "{NAME} {VERSION}: would be patched for {LINUX}; upstream gem kept for {DARWIN} (no \
         patched build yet)"
    );
    for command in [VENDOR_IT, SCAN_IT, GET_IT] {
        let server = service(&[LINUX], &[DARWIN]).await;
        mount_search(&server).await;
        let project = fresh_project(command);
        let root = project.path();
        let trees = |env: &serde_json::Value| -> Vec<(String, String, String)> {
            let events = env["events"].as_array().unwrap().iter();
            events
                .filter(|event| event["details"]["gemFix"] == UUID)
                .filter(|event| event["errorCode"] != "vendor_prebuilt_downloaded")
                .map(|event| {
                    let text = |key: &str| event[key].as_str().unwrap_or_default().to_string();
                    (text("purl"), text("uuid"), text("errorCode"))
                })
                .collect()
        };
        let expected = [
            (
                format!("{PURL}?platform={DARWIN}"),
                String::new(),
                "gem_upstream_build_kept".to_string(),
            ),
            (
                format!("{PURL}?platform={LINUX}"),
                LINUX_UUID.to_string(),
                String::new(),
            ),
        ];

        let args = with(command, &["--dry-run", "--json"]);
        let (code, dry, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{dry:#}\n{stderr}");
        assert_eq!(dry["status"], "success", "{dry:#}");
        assert_eq!(trees(&dry), expected, "{args:?}\n{dry:#}");
        for (count, n) in [
            ("verified", 1),
            ("applied", 0),
            ("skipped", 0),
            ("failed", 0),
        ] {
            assert_eq!(dry["summary"][count], n, "summary.{count}: {dry:#}");
        }
        assert_eq!(
            reference_requests(&server).await,
            [vec![UUID.to_string()], vec![LINUX_UUID.to_string()]],
            "{command:?}: the wet run's reference requests"
        );
        let downloaded = downloads(&server).await.len();
        match command[0] {
            "vendor" => assert_eq!(downloaded, 3, "the gems and the stub, verified"),
            _ => assert_eq!(downloaded, 0, "{command:?} downloads nothing"),
        }
        assert_nothing_vendored(root);

        let args = with(command, &["--dry-run"]);
        let (code, stdout, stderr) = run(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{stdout}\n{stderr}");
        assert!(stdout.contains(&line), "{args:?}\n{stdout}");
        assert_eq!(said_of_the_gem(&stderr), Vec::<&str>::new(), "{stderr}");
        assert_nothing_vendored(root);

        let args = with(command, &["--json"]);
        let (code, wet, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{wet:#}\n{stderr}");
        assert_eq!(wet["summary"]["applied"], 1, "{wet:#}");
        assert_eq!(trees(&wet), expected, "{args:?}\n{wet:#}");
        assert_eq!(
            std::fs::read(tree(root, LINUX).join(LIB)).unwrap(),
            stamped(LINUX_UUID)
        );
        assert_eq!(
            std::fs::read(tree(root, DARWIN).join(LIB)).unwrap(),
            PRISTINE
        );

        // Vendored: a dry run of a later scan asks for the gem patch's
        // list, as the wet run does, and says what that run says: each
        // tree as the copy holds it, and the gem's line.
        let asked = reference_requests(&server).await.len();
        let args = with(command, &["--dry-run", "--json"]);
        let (code, dry, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{dry:#}\n{stderr}");
        assert_eq!(dry["summary"]["verified"], 0, "{args:?}\n{dry:#}");
        assert_eq!(
            reference_requests(&server).await[asked..],
            [vec![UUID.to_string()]],
            "{args:?}"
        );
        let in_step = [
            expected[0].clone(),
            (
                expected[1].0.clone(),
                expected[1].1.clone(),
                "already_vendored".to_string(),
            ),
        ];
        assert_eq!(trees(&dry), in_step, "{args:?}\n{dry:#}");
        let args = with(command, &["--json"]);
        let (code, wet, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 0, "{args:?}\n{wet:#}\n{stderr}");
        assert_eq!(trees(&wet), in_step, "{args:?}: the real run\n{wet:#}");
        for flags in [&["--dry-run"][..], &[]] {
            let args = with(command, flags);
            let (code, stdout, stderr) = run(root, &args, &server.uri());
            assert_eq!(code, 0, "{args:?}\n{stdout}\n{stderr}");
            let kept = line.replace("would be patched for", "patched for");
            assert!(stdout.contains(&kept), "{args:?}\n{stdout}\n{stderr}");
        }
    }
}

/// A patched build the gem patch names, whose own patch is not served, is
/// no failure: still being built (`pending_build`) the platform has no
/// patched build yet, and not granted (`forbidden`) none available. Every
/// command, dry run or not, says so in the same one line and leaves the
/// gem alone. Each run learns it from the platform patches' references,
/// its second request, before it downloads anything.
#[tokio::test]
async fn a_platform_patch_that_is_not_served_is_the_same_skip_in_every_dry_and_wet_run() {
    for (status, none) in [
        ("pending_build", "no patched build yet for"),
        ("forbidden", "no patched build available for"),
    ] {
        let line = format!(
            "{NAME}@{VERSION} is not vendored: {none} {DARWIN} ({LINUX} has one). Vendored mode \
             needs a gem, patched or upstream's own, for every locked platform; `scan --mode \
             hosted` can patch the others now."
        );
        for command in [VENDOR_IT, SCAN_IT, GET_IT] {
            let server = service_of(UUID, &[(DARWIN, Some(status)), (LINUX, None)], &[]).await;
            mount_search(&server).await;
            assert_dry_and_wet_runs_skip_alike(&server, command, &line, &both_references(UUID))
                .await;
        }
    }
}

/// A newer patch of a gem already vendored, with a platform patch that is
/// not served: the vendored copy of the earlier patch stays wired and
/// untouched, the run exits 0, and its one line says that copy stays in
/// force, in a dry run as in a wet one.
#[tokio::test]
async fn an_unserved_platform_patch_keeps_the_vendored_copy_of_an_earlier_patch() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_project(root);
    let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
    assert_eq!(code, 0, "{env:#}\n{stderr}");
    let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
    let vendored = (read("Gemfile"), read("Gemfile.lock"), ledger(root));
    write_manifest(root, UUID_B);

    for (status, none) in [
        ("pending_build", "no patched build yet for"),
        ("forbidden", "no patched build available for"),
    ] {
        let newer = service_of(UUID_B, &[(DARWIN, Some(status)), (LINUX, None)], &[]).await;
        let line = format!(
            "{NAME}@{VERSION} was not brought up to date: {none} {DARWIN} ({LINUX} has one). \
             Vendored mode needs a gem, patched or upstream's own, for every locked platform; its \
             vendored copy of an earlier patch \
             stays in force as it is."
        );
        for flags in [&["--dry-run"][..], &[]] {
            let args = with(VENDOR_IT, flags);
            let (code, stdout, stderr) = run(root, &args, &newer.uri());
            assert_eq!(code, 0, "{args:?}\n{stdout}\n{stderr}");
            assert_eq!(said_of_the_gem(&stderr), [line.as_str()], "{stderr}");
            let args = with(&args, &["--json"]);
            let (code, env, stderr) = run_json(root, &args, &newer.uri());
            assert_eq!(code, 0, "{args:?}\n{env:#}\n{stderr}");
            assert_pending_skip(&env, &line);
        }
        assert_eq!(downloads(&newer).await, Vec::<String>::new());
        assert_eq!(
            (read("Gemfile"), read("Gemfile.lock"), ledger(root)),
            vendored,
            "{status}: the earlier patch stays wired and recorded"
        );
        for platform in [DARWIN, LINUX] {
            assert_eq!(
                std::fs::read(tree(root, platform).join(SO)).unwrap(),
                platform.as_bytes()
            );
        }
        assert!(!root.join(format!(".socket/vendor/gem/{UUID_B}")).exists());
    }
}

/// What stays a failure when a platform patch is not served. A copy the
/// lock is already wired to, with a damaged tree, cannot wait: its restore
/// from the patches the ledger records fails, and the copy stays as it
/// was. An eject of the gem's hosted pin is all-or-nothing: it is refused
/// whole and the lock stays hosted, byte for byte.
#[tokio::test]
async fn an_unserved_platform_patch_still_fails_a_damaged_wired_copy_and_an_eject() {
    for (status, none, restore_says) in [
        (
            "pending_build",
            "no patched build yet for",
            "is still building",
        ),
        ("forbidden", "no patched build available for", "Forbidden"),
    ] {
        let server = service(&[DARWIN, LINUX], &[]).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_project(root);
        let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
        assert_eq!(code, 0, "{env:#}\n{stderr}");
        std::fs::write(tree(root, LINUX).join(SO), b"another binary").unwrap();
        let unserved = service_of(UUID, &[(DARWIN, Some(status)), (LINUX, None)], &[]).await;
        let (code, env, stderr) = run_json(root, VENDOR, &unserved.uri());
        assert_eq!(code, 1, "{env:#}\n{stderr}");
        let failed = find_event(&env, "failed", Some("vendor_redownload_failed"));
        let why = failed["error"].as_str().unwrap_or_default();
        assert!(why.contains(restore_says), "{failed:#}");
        assert_eq!(
            std::fs::read(tree(root, LINUX).join(SO)).unwrap(),
            b"another binary",
            "the copy stays as it was"
        );
        assert_eq!(downloads(&unserved).await, Vec::<String>::new());

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (gemfile, lock) = write_hosted_project(root);
        let (code, env, stderr) = run_json(root, VENDOR, &unserved.uri());
        assert_eq!(code, 1, "{env:#}\n{stderr}");
        assert_eq!(env["error"]["code"], "eject_refused", "{env:#}");
        let failed = find_event(&env, "failed", Some("vendor_prebuilt_required"));
        assert_eq!(
            failed["error"],
            format!(
                "{NAME}@{VERSION} is not vendored: {none} {DARWIN} ({LINUX} has one). Vendored \
                 mode needs a gem, patched or upstream's own, for every locked platform; the gem \
                 stays hosted."
            )
            .as_str(),
            "{failed:#}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("Gemfile")).unwrap(),
            gemfile
        );
        assert_eq!(
            std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
            lock
        );
        assert!(!root.join(".socket/vendor").exists());
        assert_eq!(downloads(&unserved).await, Vec::<String>::new());
    }
}

/// `scan --mode vendored` over a lock that pins the gem hosted, while the
/// patch of one locked platform's build is still being built: the dry run
/// and the wet run both say the gem stays hosted, and it does, byte for
/// byte.
#[tokio::test]
async fn a_takeover_of_a_hosted_gem_with_a_build_still_being_built_stays_hosted_dry_or_wet() {
    let line = format!(
        "{NAME}@{VERSION} is not vendored: no patched build yet for {DARWIN} ({LINUX} has one). \
         Vendored mode needs a gem, patched or upstream's own, for every locked platform; the gem \
         stays hosted."
    );
    for server in [service_still_building_darwin().await] {
        mount_search(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (gemfile, lock) = write_hosted_project(root);
        install_darwin_gem(root);
        for flags in [&["--dry-run"][..], &[]] {
            let args = with(SCAN_IT, flags);
            let (code, stdout, stderr) = run(root, &args, &server.uri());
            assert_eq!(code, 0, "{args:?}\n{stdout}\n{stderr}");
            assert_eq!(said_of_the_gem(&stderr), [line.as_str()], "{stderr}");
            let args = with(&args, &["--json"]);
            let (code, env, stderr) = run_json(root, &args, &server.uri());
            assert_eq!(code, 0, "{args:?}\n{env:#}\n{stderr}");
            assert_pending_skip(&env, &line);
            assert_eq!(
                std::fs::read_to_string(root.join("Gemfile")).unwrap(),
                gemfile
            );
            assert_eq!(
                std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
                lock
            );
            assert!(!root.join(".socket/vendor/gem").exists());
        }
        assert_eq!(downloads(&server).await, Vec::<String>::new());
    }
}

/// No run tells a gem that stays hosted to run hosted mode. A hosted gem
/// with a locked platform whose patched build is still being built reaches the vendored
/// backend three ways: `scan` and `get` take it over (their dry runs ask
/// the patch service with no record of the patch), and `vendor` ejects it,
/// which is all or nothing and so fails. Each of them, dry or wet, for a
/// person and as `--json`, says that the gem stays hosted, and nothing it
/// prints names `--mode hosted`, which is what a gem with no hosted pin is
/// told to run.
#[tokio::test]
async fn no_run_tells_a_gem_that_stays_hosted_to_run_hosted_mode() {
    let stays = format!(
        "{NAME}@{VERSION} is not vendored: no patched build yet for {DARWIN} ({LINUX} has one). \
         Vendored mode needs a gem, patched or upstream's own, for every locked platform; the gem \
         stays hosted."
    );
    for command in [SCAN_IT, GET_IT, VENDOR_IT] {
        let server = service_still_building_darwin().await;
        mount_search(&server).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (gemfile, lock) = write_hosted_project(root);
        if command[0] == "scan" {
            install_darwin_gem(root);
        }
        let exit = i32::from(command[0] == "vendor");
        for flags in [&["--dry-run"][..], &[]] {
            for json in [&[][..], &["--json"]] {
                let args = with(&with(command, flags), json);
                let (code, stdout, stderr) = run(root, &args, &server.uri());
                assert_eq!(code, exit, "{args:?}\n{stdout}\n{stderr}");
                let said = format!("{stdout}\n{stderr}");
                assert!(said.contains(&stays), "{args:?}\n{said}");
                assert!(
                    !said.contains("--mode hosted"),
                    "{args:?} names hosted mode to a gem that is hosted:\n{said}"
                );
                assert_eq!(
                    std::fs::read_to_string(root.join("Gemfile")).unwrap(),
                    gemfile
                );
                assert_eq!(
                    std::fs::read_to_string(root.join("Gemfile.lock")).unwrap(),
                    lock
                );
                assert!(!root.join(".socket/vendor/gem").exists());
            }
        }
        assert_eq!(downloads(&server).await, Vec::<String>::new());
    }

    // The same platforms for a gem with no hosted pin: hosted mode is what
    // patches the others.
    let server = service_still_building_darwin().await;
    let project = fresh_project(VENDOR_IT);
    let (code, stdout, stderr) = run(project.path(), VENDOR_IT, &server.uri());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stderr.contains("`scan --mode hosted` can patch the others now."),
        "{stderr}"
    );
    assert!(!stderr.contains("stays hosted"), "{stderr}");
}

/// Offline, the patch service may not be asked, so no dry run promises to
/// vendor the gem. `vendor --dry-run --offline` ends as the wet run does,
/// in the same failure, and `scan` and `get` refuse `--offline` outright.
/// No request is made.
#[tokio::test]
async fn an_offline_dry_run_asks_nothing_and_promises_nothing() {
    let server = service(&[DARWIN, LINUX], &[]).await;
    mount_search(&server).await;
    let project = fresh_project(VENDOR_IT);
    let root = project.path();
    for flags in [&["--offline", "--dry-run"][..], &["--offline"]] {
        let args = with(VENDOR_IT, flags);
        let (code, stdout, stderr) = run(root, &args, &server.uri());
        assert_eq!(code, 1, "{args:?}\n{stdout}\n{stderr}");
        assert!(!stdout.contains("vendor 1 package"), "{stdout}");
        let args = with(&args, &["--json"]);
        let (code, env, stderr) = run_json(root, &args, &server.uri());
        assert_eq!(code, 1, "{args:?}\n{env:#}\n{stderr}");
        assert_eq!(
            gem_events(&env, "failed"),
            [(PURL, "", "", "", "vendor_service_offline_conflict")],
            "{env:#}"
        );
        assert_eq!(env["summary"]["verified"], 0, "{env:#}");
        assert_nothing_vendored(root);
    }
    for command in [SCAN_IT, GET_IT] {
        let project = fresh_project(command);
        let args = with(command, &["--offline", "--dry-run", "--json"]);
        let (code, env, stderr) = run_json(project.path(), &args, &server.uri());
        assert_ne!(code, 0, "{args:?}\n{env:#}\n{stderr}");
        assert_eq!(env["error"]["code"], "offline_unsupported", "{env:#}");
    }
    assert_eq!(
        server.received_requests().await.unwrap_or_default().len(),
        0,
        "offline"
    );
}

/// The contract and the guide say what the CLI says. The remedy of a build
/// that was replaced is the vendored scan alone, in the row of its code as
/// in the message. What vendored mode needs of a gem locked as platform
/// gems is a gem for every locked platform, patched or upstream's. And both
/// say which releases read a copy with a tree of upstream's gem.
#[test]
fn the_contract_and_the_guide_say_what_the_cli_says() {
    let cli = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: std::path::PathBuf| {
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .replace("\r\n", "\n")
    };
    let contract = read(cli.join("CLI_CONTRACT.md"));
    let guide = read(cli.join("../../docs/ecosystems.md"));

    let row = contract
        .lines()
        .find(|line| line.starts_with("| `vendor_prebuilt_replaced` |"))
        .expect("the row of vendor_prebuilt_replaced");
    assert!(
        row.ends_with(
            "the one command that works: run `socket-patch scan --mode vendored`, which vendors \
             what the patch service serves now. |"
        ),
        "{row}"
    );
    assert!(!row.contains("socket-patch rollback"), "{row}");

    assert!(
        contract.contains(
            "Vendored mode needs a gem, patched or upstream's own, for every locked platform"
        ),
        "the contract quotes the line"
    );
    for (name, text) in [("contract", &contract), ("guide", &guide)] {
        assert!(!text.contains("needs every locked platform"), "{name}");
        // What released 5.1.0 does on such a copy was run, not assumed:
        // it fails the check and attests nothing for the gem.
        assert!(
            text.contains(
                "5.1.0 and earlier have no platform-gem vendoring and do not read such a copy"
            ) && !text.contains("can attest the gem as patched for every platform"),
            "{name}"
        );
    }
}

/// The contract and the guide say which releases read a gem vendored as
/// platform gems. Released 5.1.0 was run on such a copy: it has no
/// platform-gem vendoring, its `vendor --check` fails and its `vex` leaves
/// the gem out, so both say to use the release that vendored the copy or
/// a later one.
#[test]
fn the_contract_and_the_guide_say_which_releases_read_a_platform_gem_copy() {
    let cli = Path::new(env!("CARGO_MANIFEST_DIR"));
    for doc in ["CLI_CONTRACT.md", "../../docs/ecosystems.md"] {
        let text = std::fs::read_to_string(cli.join(doc))
            .unwrap_or_else(|e| panic!("{doc}: {e}"))
            .replace("\r\n", "\n");
        assert!(
            text.contains(
                "5.1.0 and earlier have no platform-gem vendoring and do not read such a copy"
            ) && text.contains("the release that vendored it or a later one"),
            "{doc}"
        );
    }
}

/// A platform the project drops after the gem is vendored (#2283) needs
/// no revert, whichever tree the copy holds for it: a patched build or
/// upstream's own gem. `bundle lock --remove-platform` takes the platform
/// and its spec entry out of the wired lock and leaves the copy as it is,
/// so the copy still holds that platform's tree and Bundler can lock the
/// platform again from it. Every report therefore goes on naming the
/// build as the ledger records it: a later run finds the copy in step and
/// writes nothing, `vendor --check` verifies it, and `vex` attests the
/// patched tree and states the tree of upstream's gem `affected`. The
/// revert gives back the registry lock without the removed platform,
/// which is the lock Bundler writes for that removal.
#[tokio::test]
async fn a_platform_removed_from_the_lock_keeps_the_copy_and_reverts_without_it() {
    let darwin_purl = format!("{PURL}?platform={DARWIN}");
    let linux_purl = format!("{PURL}?platform={LINUX}");
    for dropped in [DARWIN, LINUX] {
        let server = service(&[LINUX], &[DARWIN]).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_project(root);
        let (code, env, stderr) = run_json(root, VENDOR, &server.uri());
        assert_eq!(code, 0, "{env:#}\n{stderr}");
        // What `bundle lock --remove-platform <dropped>` leaves of a lock:
        // the platform and the gem's entry for it are gone.
        let without = |lock: &str| -> String {
            let entry = format!("    {NAME} ({VERSION}-{dropped})\n");
            let platform = format!("  {dropped}\n");
            assert!(lock.contains(&entry) && lock.contains(&platform), "{lock}");
            lock.split_inclusive('\n')
                .filter(|line| *line != entry && *line != platform)
                .collect()
        };
        let lock_path = root.join("Gemfile.lock");
        let removed = without(&std::fs::read_to_string(&lock_path).unwrap());
        std::fs::write(&lock_path, &removed).unwrap();
        let state_path = root.join(".socket/vendor/state.json");
        let state = std::fs::read(&state_path).unwrap();
        // The events of the gem's trees, as the ledger records them: the
        // advisory one of upstream's gem, then the patched build.
        let assert_trees = |env: &serde_json::Value, action: &str, code: &str| {
            let trees: Vec<&serde_json::Value> = env["events"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|event| event["details"]["gemFix"] == UUID)
                .collect();
            assert_eq!(trees.len(), 2, "{dropped}: {env:#}");
            let (upstream, patched) = (trees[0], trees[1]);
            assert_eq!(upstream["purl"], darwin_purl.as_str(), "{env:#}");
            assert_eq!(upstream["errorCode"], "gem_upstream_build_kept", "{env:#}");
            assert!(upstream.get("uuid").is_none(), "{env:#}");
            assert_eq!(patched["action"], action, "{dropped}: {env:#}");
            assert_eq!(patched["purl"], linux_purl.as_str(), "{env:#}");
            assert_eq!(patched["uuid"], LINUX_UUID, "{env:#}");
            assert_eq!(patched["errorCode"], code, "{dropped}: {env:#}");
            assert!(
                env["warnings"].as_array().is_none_or(Vec::is_empty),
                "{dropped}: {env:#}"
            );
        };

        // 1. `vendor --check` verifies the copy.
        let (code, env, stderr) = run_json(root, &["vendor", "--check", "--json"], &server.uri());
        assert_eq!(code, 0, "{dropped}: {env:#}\n{stderr}");
        assert_eq!(env["summary"]["verified"], 1, "{env:#}");
        assert_eq!(env["summary"]["failed"], 0, "{env:#}");
        assert_trees(&env, "verified", "vendor_check_ok");

        // 2. A later run, previewed and wet: in step, nothing written.
        for more in [&["--dry-run"][..], &[]] {
            let (code, env, stderr) = run_json(root, &with(VENDOR, more), &server.uri());
            assert_eq!(code, 0, "{dropped}: {env:#}\n{stderr}");
            assert_eq!(env["summary"]["applied"], 0, "{env:#}");
            assert_eq!(env["summary"]["failed"], 0, "{env:#}");
            assert_trees(&env, "skipped", "already_vendored");
        }
        assert_eq!(std::fs::read_to_string(&lock_path).unwrap(), removed);
        assert_eq!(std::fs::read(&state_path).unwrap(), state);
        assert!(
            tree(root, DARWIN).is_dir() && tree(root, LINUX).is_dir(),
            "{dropped}: the copy keeps every tree"
        );

        // 3. `vex`, offline: each tree as it is.
        let out = root.join("vex.json");
        let vex = [
            "vex",
            "--offline",
            "--json",
            "--product",
            "pkg:gem/app@1.0.0",
            "--output",
            out.to_str().unwrap(),
        ];
        let (code, env, stderr) = run_json(root, &vex, &server.uri());
        assert_eq!(code, 0, "{dropped}: {env:#}\n{stderr}");
        let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let status_of = |purl: &str| -> Vec<&str> {
            let statements = doc["statements"].as_array().unwrap().iter();
            statements
                .filter(|statement| statement.to_string().contains(purl))
                .map(|statement| statement["status"].as_str().unwrap_or_default())
                .collect()
        };
        assert_eq!(
            status_of(&linux_purl),
            ["not_affected"],
            "{dropped}: {doc:#}"
        );
        assert_eq!(status_of(&darwin_purl), ["affected"], "{dropped}: {doc:#}");

        // 4. Revert: the registry lock without the removed platform.
        let (code, env, stderr) = run_json(root, &["vendor", "--revert", "--json"], &server.uri());
        assert_eq!(code, 0, "{dropped}: {env:#}\n{stderr}");
        assert!(
            env["warnings"].as_array().is_none_or(Vec::is_empty),
            "{dropped}: {env:#}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("Gemfile")).unwrap(),
            GEMFILE
        );
        assert_eq!(
            std::fs::read_to_string(&lock_path).unwrap(),
            without(&lock()),
            "{dropped}"
        );
        assert!(!root.join(".socket/vendor").exists(), "{dropped}");
    }
}
