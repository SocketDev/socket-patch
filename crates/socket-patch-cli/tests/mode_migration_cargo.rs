//! Real-cargo mode-migration e2e: vendored ⇄ hosted takeovers must leave the
//! project FULLY in the new mode — or refuse. The vendored wiring is the
//! root `Cargo.toml`'s `[patch.crates-io]` (v5); the hosted wiring is the
//! `registry = "socket-patch-<uuid>"` pin in the same manifest plus the
//! `.cargo/config.toml` registry block — so both directions edit Cargo.toml
//! and each must leave none of the other mode's lines behind.
//!
//! Pins the cargo mode-takeover failure class: neither direction may exit 0
//! while leaving the project unbuildable under `--locked` (a leftover
//! `[patch.crates-io]` after a hosted takeover; a surviving
//! `registry = "socket-patch-…"` Cargo.toml pin after a vendored takeover), a
//! double takeover must keep the unrecoverable crates.io lock originals in
//! the vendored ledger, and the takeover classifier must never tell the user
//! to delete live hosted state. v5 hosted mode keeps no ledger: vendoring
//! over a hosted pin first restores the crates.io entry (re-resolved from
//! the sparse index — a wiremock here via `SOCKET_CRATES_INDEX`), and an
//! unrestorable pin (offline) is refused.
//!
//! Each scenario drives the REAL binary against real cargo (network used for
//! the crates.io fixture build only; the hosted registry is wiremock) and
//! proves the terminal state with `cargo build --locked` on a fresh checkout.
//!
//! MANIFEST-LESS VEX after every takeover (`vex_e2e_common`): on the fresh
//! checkout the terminal mode's patch — and ONLY it — attests with its
//! marker: `(redirected)` for the hosted uuid after vendored → hosted,
//! `(vendored)` for the vendored uuid after hosted → vendored and after the
//! A → B → A round trip. (0) with the manifest still naming the displaced
//! patch (the wired uuid wins), (1) manifest deleted / ledgers kept (zero
//! API calls for a vendored pin; a hosted pin's record — v5 keeps no hosted
//! ledger — comes from the API), (2) ledgers deleted (lockfile wiring + API
//! record), (3)
//! `--offline` with no ledger → `record_unavailable`, zero requests. The
//! displaced patch is never attested.
//!
//! Toolchain / lock format: `cargo_e2e_matrix` (`SOCKET_PATCH_CARGO_E2E_*`).
//!
//! Skips (println) when `cargo` is missing or crates.io is unreachable for
//! the fixture build (a failure instead under
//! `SOCKET_PATCH_CARGO_E2E_REQUIRED=1`); all assertions after that are hard.

#[path = "common/mod.rs"]
mod common;
use common::envelope::warning_codes;
use common::{binary, git_sha256, sha256_hex};

#[path = "prebuilt_common/mod.rs"]
mod prebuilt_common;

use std::path::{Path, PathBuf};
use std::process::Output;

use base64::Engine as _;
use sha2::Digest;
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "cargo_e2e_matrix/mod.rs"]
mod cargo_e2e_matrix;
#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;
use vex_e2e_common::{
    assert_absent, assert_attested, assert_not_attested, run_vex, strip_ledgers, strip_manifest,
    Marker, PatchApi, VexRun,
};

const ORG: &str = "test-org";
const DEP: &str = "cfg-if";
const UUID_V: &str = "2b3c4d5e-6f70-4a1b-8c2d-0123456789ab"; // vendored patch
const UUID_H: &str = "6b7c8d9e-0f1a-4a1b-8c2d-3e4f5a6b7c8d"; // hosted patch
const TOKEN: &str = "33333333-3333-4333-8333-333333333333";
const GHSA: &str = "GHSA-migr-cargo-test";
/// Doc comment required: cfg-if denies `missing_docs` and path deps get no
/// `--cap-lints allow`.
const PATCH_SUFFIX: &str =
    "\n/// Socket-patch capstone marker (added by the patch).\npub fn socket_patched() -> u32 { 1 }\n";

fn run_socket(cwd: &Path, args: &[&str], cargo_home: &Path) -> (i32, String, String) {
    run_socket_env(cwd, args, cargo_home, &[])
}

/// [`run_socket`] with extra env applied after the scrub.
fn run_socket_env(
    cwd: &Path,
    args: &[&str],
    cargo_home: &Path,
    env: &[(&str, &str)],
) -> (i32, String, String) {
    let mut cmd = common::hermetic_command(&binary());
    cmd.current_dir(cwd);
    common::hermetic::scrub_extra(&mut cmd, &[common::hermetic::Extra::Venv]);
    cmd.env("CARGO_HOME", cargo_home);
    cargo_e2e_matrix::isolate_build_dirs(&mut cmd);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let _fixture = prebuilt_common::prepare_command(
        &mut cmd,
        cwd,
        args,
        &[("CARGO_HOME", cargo_home.to_str().unwrap())],
    );
    let out = cmd.output().expect("failed to run socket-patch binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Real cargo under the matrix's pinned toolchain (if any), the fixture's
/// private CARGO_HOME and no ambient CARGO_TARGET_DIR.
fn cargo(cwd: &Path, args: &[&str], cargo_home: &Path) -> Output {
    cargo_e2e_matrix::cargo_command(cwd, cargo_home)
        .args(args)
        .output()
        .expect("failed to run cargo")
}

fn assert_build_ok(tag: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{tag} must succeed, got {}:\nstdout=<<<{}>>>\nstderr=<<<{}>>>",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn stage_patch(proj: &Path, purl: &str, before: &[u8], after: &[u8]) {
    let socket = proj.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let manifest = serde_json::json!({
        "patches": { purl: {
            "uuid": UUID_V,
            "exportedAt": "2026-01-01T00:00:00Z",
            "files": { "src/lib.rs": {
                "beforeHash": git_sha256(before),
                "afterHash": git_sha256(after),
            }},
            "vulnerabilities": { GHSA: {
                "cves": ["CVE-2026-88888"],
                "summary": "migration vuln", "severity": "high", "description": "d",
            }},
            "description": "migration patch", "license": "MIT", "tier": "free",
        }}
    });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(git_sha256(after)), after).unwrap();
}

fn locked_version(lock_text: &str, name: &str) -> Option<String> {
    let needle = format!("name = \"{name}\"");
    let mut lines = lock_text.lines();
    while let Some(line) = lines.next() {
        if line.trim() == needle {
            for l in lines.by_ref() {
                let t = l.trim();
                if let Some(v) = t.strip_prefix("version = \"") {
                    return Some(v.trim_end_matches('"').to_string());
                }
                if t == "[[package]]" {
                    break;
                }
            }
        }
    }
    None
}

fn package_block(lock_text: &str, name: &str) -> Option<String> {
    let needle = format!("name = \"{name}\"");
    lock_text
        .split("[[package]]")
        .find(|block| block.lines().any(|l| l.trim() == needle))
        .map(str::to_string)
}

fn find_registry_crate(cargo_home: &Path, leaf: &str) -> Option<PathBuf> {
    let src = cargo_home.join("registry").join("src");
    for entry in std::fs::read_dir(&src).ok()? {
        let candidate = entry.ok()?.path().join(leaf);
        if candidate.is_dir() {
            return Some(candidate);
        }
    }
    None
}

fn sparse_index_rel(name: &str) -> String {
    match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

fn build_patched_crate(
    stage_root: &Path,
    crate_dir: &Path,
    version: &str,
    patched: &[u8],
) -> Vec<u8> {
    let leaf = format!("{DEP}-{version}");
    let pkg_dir = stage_root.join(&leaf);
    common::fs_tree::copy_tree(crate_dir, &pkg_dir);
    let _ = std::fs::remove_file(pkg_dir.join(".cargo-checksum.json"));
    std::fs::write(pkg_dir.join("src/lib.rs"), patched).unwrap();
    let mut bytes = Vec::new();
    {
        let enc = flate2::write::GzEncoder::new(&mut bytes, flate2::Compression::new(6));
        let mut builder = tar::Builder::new(enc);
        builder.append_dir_all(&leaf, &pkg_dir).unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    bytes
}

/// Consumer crate fixture: build once against real crates.io to populate the
/// private CARGO_HOME + Cargo.lock. `None` (with a SKIP println) when the
/// toolchain or network is unavailable.
fn stage_fixture(tmp: &Path) -> Option<(PathBuf, PathBuf, String, PathBuf)> {
    if !cargo_e2e_matrix::cargo_available("mode_migration_cargo") {
        return None;
    }
    let proj = tmp.join("proj");
    let cargo_home = tmp.join("cargo-home");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(&cargo_home).unwrap();
    std::fs::write(
        proj.join("Cargo.toml"),
        format!(
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{DEP} = \"1.0\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        proj.join("src/main.rs"),
        "fn main() { println!(\"baseline\"); }\n",
    )
    .unwrap();
    let build = cargo(&proj, &["build", "-q"], &cargo_home);
    if !build.status.success() {
        let _ = cargo_e2e_matrix::skip(
            "mode_migration_cargo",
            &format!(
                "baseline cargo build failed (no cargo or no network):\n{}",
                String::from_utf8_lossy(&build.stderr)
            ),
        );
        return None;
    }
    // The matrix's lock format (v1–v4) for the committed baseline.
    cargo_e2e_matrix::apply_lock_version(&proj);
    let lock_text = std::fs::read_to_string(proj.join("Cargo.lock")).unwrap();
    let version = locked_version(&lock_text, DEP).unwrap();
    let crate_dir = find_registry_crate(&cargo_home, &format!("{DEP}-{version}")).unwrap();
    Some((proj, cargo_home, version, crate_dir))
}

/// Mount the full hosted-mode mock set (discovery + reference + view + sparse
/// index + download) for patch UUID_H over `purl`.
async fn mount_hosted_mocks(
    server: &MockServer,
    purl: &str,
    version: &str,
    crate_bytes: &[u8],
    orig: &[u8],
    patched: &[u8],
) -> String {
    mount_patch_mocks(server, UUID_H, purl, version, crate_bytes, orig, patched).await
}

/// [`mount_hosted_mocks`] offering the patch as `uuid`: with [`UUID_V`], the
/// patch a staged agent-mode record already names.
async fn mount_patch_mocks(
    server: &MockServer,
    uuid: &str,
    purl: &str,
    version: &str,
    crate_bytes: &[u8],
    orig: &[u8],
    patched: &[u8],
) -> String {
    prebuilt_common::mount_download(
        server,
        purl,
        // Hosted-mode scenarios also offer UUID_V for the return to
        // vendored mode. A vendored-only run can select a newer UUID.
        if uuid == UUID_H { UUID_V } else { uuid },
        &format!("{DEP}-{version}.crate"),
        crate_bytes,
    )
    .await;
    let cksum = sha256_hex(crate_bytes);
    let sri512 = format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(crate_bytes))
    );
    // Production-shaped index path: manifest-less VEX reads the hosted
    // uuid out of the lock's `source` (with `--patch-server-url`).
    let index_rel = format!("/patch-registry/cargo/{TOKEN}/{uuid}/index");
    let index_url = format!("sparse+{}{index_rel}/", server.uri());
    let hosted_url = format!(
        "{}/patch/cargo/{DEP}/{version}/{TOKEN}/{uuid}/{DEP}-{version}.crate",
        server.uri()
    );
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{
                "purl": purl,
                "patches": [{
                    "uuid": uuid, "purl": purl, "tier": "free",
                    "cveIds": [], "ghsaIds": [], "severity": "high",
                    "title": "cargo migration fixture"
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
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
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
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": {
                uuid: {
                    "status": "granted",
                    "url": hosted_url,
                    "purl": purl,
                    // sha512 too: a plain `vendor` eject downloads this
                    // same prebuilt artifact into `.socket/vendor/`.
                    "artifacts": [{
                        "kind": "tarball",
                        "url": hosted_url,
                        "integrity": { "sha256": cksum, "sha512": sri512 }
                    }],
                    "registryOverride": {
                        "kind": "cargo-sparse",
                        "indexUrl": index_url,
                        "identifiers": {
                            "name": DEP,
                            "version": version,
                            "cargoCksumSha256": cksum,
                        }
                    }
                }
            }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "uuid": uuid,
            "purl": purl,
            "publishedAt": "2026-01-01T00:00:00Z",
            "files": {
                "src/lib.rs": {
                    "beforeHash": compute_git_sha256_from_bytes(orig),
                    "afterHash": compute_git_sha256_from_bytes(patched),
                }
            },
            "vulnerabilities": {
                GHSA: {
                    "cves": ["CVE-2026-2222"],
                    "summary": "migration vuln", "severity": "high", "description": "d"
                }
            },
            "description": "x", "license": "MIT", "tier": "free"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{index_rel}/config.json")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "dl": format!("{}/dl", server.uri()),
            "api": server.uri(),
        })))
        .mount(server)
        .await;
    let index_line = serde_json::json!({
        "name": DEP, "vers": version, "deps": [], "cksum": cksum,
        "features": {}, "yanked": false,
    })
    .to_string();
    Mock::given(method("GET"))
        .and(path(format!("{index_rel}/{}", sparse_index_rel(DEP))))
        .respond_with(ResponseTemplate::new(200).set_body_raw(index_line, "text/plain"))
        .mount(server)
        .await;
    // The granted artifact itself (what a `vendor` eject downloads).
    Mock::given(method("GET"))
        .and(path(format!(
            "/patch/cargo/{DEP}/{version}/{TOKEN}/{uuid}/{DEP}-{version}.crate"
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(crate_bytes.to_vec(), "application/octet-stream"),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/dl/{DEP}/{version}/download")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(crate_bytes.to_vec(), "application/octet-stream"),
        )
        .mount(server)
        .await;
    index_url
}

/// Serve a crates.io sparse-index row for DEP@`version` carrying the
/// PRISTINE lock's checksum, from `server` under `/crates-index` — what the
/// v5 upstream restore reads (`SOCKET_CRATES_INDEX`) to put a hosted
/// Cargo.lock entry back on crates.io. Mirroring the pristine value keeps
/// the unwind hermetic. Returns the index base.
async fn mount_crates_index(server: &MockServer, version: &str, pristine_lock: &str) -> String {
    let cksum = cargo_e2e_matrix::parse_lock(pristine_lock)
        .into_iter()
        .find(|p| p.name == DEP)
        .and_then(|p| p.checksum)
        .expect("pristine lock has a checksum");
    let row = serde_json::json!({
        "name": DEP, "vers": version, "deps": [], "cksum": cksum,
        "features": {}, "yanked": false,
    })
    .to_string();
    Mock::given(method("GET"))
        .and(path(format!("/crates-index/{}", sparse_index_rel(DEP))))
        .respond_with(ResponseTemplate::new(200).set_body_raw(row, "text/plain"))
        .mount(server)
        .await;
    format!("{}/crates-index", server.uri())
}

/// Plain `vendor --json` ONLINE over a hosted pin on `server`'s origin
/// (`--patch-server-url`, which is also the artifact service), the crates
/// index mirrored at `index`. With a hosted pin in scope, `vendor` EJECTS
/// that pin and ignores the manifest, so the patch record comes from
/// `server`'s API (`patches/view/UUID_H`).
fn vendor_over_hosted(
    proj: &Path,
    cargo_home: &Path,
    server: &MockServer,
    index: &str,
) -> (i32, String, String) {
    run_socket_env(
        proj,
        &[
            "vendor",
            "--json",
            "--patch-server-url",
            server.uri().as_str(),
            "--api-url",
            server.uri().as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--cwd",
            proj.to_str().unwrap(),
        ],
        cargo_home,
        &[("SOCKET_CRATES_INDEX", index)],
    )
}

/// The decided contract of a plain `vendor` over a hosted pin while
/// `.socket/manifest.json` also names a patch (UUID_V) for the same purl:
/// only the hosted lockfile pin (UUID_H) is vendored; the manifest is
/// neither used to select patches nor rewritten. Vendoring the manifest's
/// patches instead takes a full `scan --mode vendored`.
fn assert_ejected_hosted_pin_only(proj: &Path, envelope: &serde_json::Value, manifest: &str) {
    assert_eq!(envelope["status"], "success", "{envelope:#}");
    assert_eq!(envelope["summary"]["applied"], 1, "{envelope:#}");
    assert!(
        proj.join(format!(".socket/vendor/cargo/{UUID_H}")).is_dir(),
        "the hosted pin's patch is vendored: {envelope:#}"
    );
    assert!(
        !proj.join(format!(".socket/vendor/cargo/{UUID_V}")).exists(),
        "the manifest-only patch must not be vendored while a hosted pin is in scope"
    );
    assert!(
        !envelope.to_string().contains(UUID_V),
        "the manifest-only patch is not part of the eject: {envelope:#}"
    );
    assert_eq!(
        read(proj, ".socket/manifest.json"),
        manifest,
        "the eject never rewrites the manifest"
    );
}

/// Manifest-less VEX over a post-takeover fresh checkout: `wired` (uuid +
/// marker) must attest, `displaced` never. Runs on a blocking thread (the
/// shared `PatchApi` brings its own runtime).
struct TakeoverVex {
    fresh: PathBuf,
    home: PathBuf,
    purl: String,
    patched: Vec<u8>,
    wired: (&'static str, Marker),
    displaced: &'static str,
    /// The hosted index origin (`--patch-server-url`).
    server_uri: String,
}

impl TakeoverVex {
    async fn run(self) {
        if let Err(e) = tokio::task::spawn_blocking(move || self.steps()).await {
            std::panic::resume_unwind(e.into_panic());
        }
    }

    fn steps(self) {
        let bin = binary();
        // Each patch's own alias: the vendored record (the staged
        // manifest's) and the hosted one (the view mock's) differ.
        let vulns_of = |u: &str| -> [(&'static str, &'static [&'static str]); 1] {
            if u == UUID_V {
                [(GHSA, &["CVE-2026-88888"])]
            } else {
                [(GHSA, &["CVE-2026-2222"])]
            }
        };
        let (uuid, marker) = self.wired;
        let vulns = vulns_of(uuid);
        let vulns = vulns.as_slice();
        let after = vex_e2e_common::git_sha256(&self.patched);
        let view = |u: &str| {
            vex_e2e_common::patch_view(u, &self.purl, &[("src/lib.rs", &after)], &vulns_of(u))
        };
        let api = PatchApi::start(vec![
            (UUID_V.to_string(), view(UUID_V)),
            (UUID_H.to_string(), view(UUID_H)),
        ]);
        let run = VexRun {
            product: Some("pkg:cargo/app@1.0.0".to_string()),
            patch_server_url: Some(self.server_uri.clone()),
            ..VexRun::online(&api)
        }
        .env("CARGO_HOME", &self.home);
        let fresh = self.fresh.as_path();
        let only_wired = |doc: &serde_json::Value, step: &str| {
            assert_attested(doc, &self.purl, uuid, marker, vulns);
            assert!(
                !doc.to_string().contains(self.displaced),
                "{step}: the displaced patch {} must never be attested: {doc:#}",
                self.displaced
            );
        };

        // (0) The manifest (still naming the displaced vendored patch
        //     after a hosted takeover) is present: the wired uuid wins.
        if fresh.join(".socket/manifest.json").exists() {
            let out = run_vex(&bin, fresh, &run);
            assert_eq!(out.code, Some(0), "(0) with manifest:\n{out}");
            only_wired(out.doc(), "(0)");
        }
        // (1) Manifest deleted, ledgers kept. A vendored pin's record lives
        //     in the vendor ledger (zero API calls); v5 hosted mode keeps no
        //     ledger, so a hosted pin's record comes from the API.
        strip_manifest(fresh);
        let before = api.request_count();
        let out = run_vex(&bin, fresh, &run);
        assert_eq!(out.code, Some(0), "(1) manifest deleted:\n{out}");
        only_wired(out.doc(), "(1)");
        if matches!(marker, Marker::Redirected) {
            assert!(
                api.view_requests(uuid) >= 1,
                "(1) the hosted record is fetched from the API"
            );
            assert_eq!(
                api.view_requests(self.displaced),
                0,
                "(1) never asked for the displaced one"
            );
        } else {
            assert_eq!(
                api.request_count(),
                before,
                "(1) the vendor ledger record needs no API"
            );
        }
        // (2) Ledgers deleted: the lockfile wiring + the API's record.
        strip_ledgers(fresh);
        let out = run_vex(&bin, fresh, &run);
        assert_eq!(out.code, Some(0), "(2) lockfile-only:\n{out}");
        only_wired(out.doc(), "(2)");
        assert!(api.view_requests(uuid) >= 1, "(2) fetched the wired record");
        assert_eq!(
            api.view_requests(self.displaced),
            0,
            "(2) never asked for the displaced one"
        );
        // (3) Offline, no ledger.
        let before = api.request_count();
        let out = run_vex(
            &bin,
            fresh,
            &VexRun {
                offline: true,
                ..run.clone()
            },
        );
        assert_eq!(out.code, Some(1), "(3) offline:\n{out}");
        assert_not_attested(&out.envelope, &self.purl, "record_unavailable");
        assert_absent(out.doc.as_ref(), &self.purl);
        assert_eq!(api.request_count(), before, "(3) --offline made a request");
    }
}

/// Copy ONLY the committable files to a fresh dir (the fresh-checkout proof).
fn fresh_checkout(proj: &Path, tmp: &Path, tag: &str) -> (PathBuf, PathBuf) {
    let fresh = tmp.join(format!("fresh-{tag}"));
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(proj.join("Cargo.toml"), fresh.join("Cargo.toml")).unwrap();
    std::fs::copy(proj.join("Cargo.lock"), fresh.join("Cargo.lock")).unwrap();
    if proj.join(".cargo").exists() {
        common::fs_tree::copy_tree(&proj.join(".cargo"), &fresh.join(".cargo"));
    }
    common::fs_tree::copy_tree(&proj.join("src"), &fresh.join("src"));
    if proj.join(".socket").exists() {
        common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    }
    let home = tmp.join(format!("fresh-home-{tag}"));
    std::fs::create_dir_all(&home).unwrap();
    (fresh, home)
}

/// `version` tagged for `uuid` (the vendored copy's version).
fn tagged(version: &str, uuid: &str) -> String {
    socket_patch_core::vendor::cargo_tag::tag_version(version, uuid)
}

/// The dep's `Cargo.lock` entry has exactly version `want`.
fn assert_lock_version(proj: &Path, want: &str, tag: &str) {
    let lock = read(proj, "Cargo.lock");
    assert_eq!(
        locked_version(&lock, DEP).as_deref(),
        Some(want),
        "{tag}: the {DEP} lock entry version:\n{lock}"
    );
}

fn read(proj: &Path, rel: &str) -> String {
    std::fs::read_to_string(proj.join(rel)).unwrap_or_default()
}

/// Every project file outside `target/` (relative path → bytes).
fn project_snapshot(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if std::fs::symlink_metadata(&p).unwrap().is_dir() {
                if p != root.join("target") {
                    walk(root, &p, out);
                }
            } else {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn vendor_ledger_claims(proj: &Path, purl: &str) -> bool {
    read(proj, ".socket/vendor/state.json").contains(purl)
}

// ── C1 / C4b: vendored → hosted takeover ────────────────────────────────────
// The hosted scan must revert the vendored state first, leave the project
// PURELY hosted (fresh checkout builds under --locked), and no later vendored
// no-op may emit the inverted `vendor_supersedes_redirect` warning.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_then_hosted_takeover_leaves_pure_hosted() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let orig = std::fs::read(crate_dir.join("src/lib.rs")).unwrap();
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    stage_patch(&proj, &purl, &orig, &patched);

    // A: vendor (offline).
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "vendor failed: {stdout}\n{stderr}");
    assert!(
        vendor_ledger_claims(&proj, &purl),
        "vendored ledger claims the purl"
    );

    // B: hosted redirect over the vendored state — the takeover.
    let server = MockServer::start().await;
    let crate_bytes =
        build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched);
    mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched).await;
    let uri = server.uri();
    let hosted_args = [
        "scan",
        "--mode",
        "hosted",
        "--json",
        "--yes",
        "--cwd",
        proj.to_str().unwrap(),
        "--api-url",
        &uri,
        "--org",
        ORG,
        "--api-token",
        "fake",
    ];
    // The dry run stages the same takeover in memory and drops it: every
    // project byte, `.socket/` and the committed crate copy included, stays.
    let before = project_snapshot(&proj);
    let dry: Vec<&str> = hosted_args.iter().copied().chain(["--dry-run"]).collect();
    let (code, stdout, stderr) = run_socket(&proj, &dry, &cargo_home);
    assert_eq!(code, 0, "hosted dry run failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("redirect_would_revert_vendored"),
        "the takeover is previewed: {stdout}"
    );
    assert!(
        project_snapshot(&proj) == before,
        "a dry-run takeover changes nothing: {stdout}"
    );

    let (code, stdout, stderr) = run_socket(&proj, &hosted_args, &cargo_home);
    assert_eq!(code, 0, "hosted scan failed: {stdout}\n{stderr}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert_eq!(hosted_pinned(&envelope), 1, "{stdout}");
    // The takeover is surfaced, and it really reverted the vendored state.
    assert!(
        stdout.contains("redirect_takeover_reverted_vendored"),
        "takeover warning missing: {stdout}"
    );

    // The project is FULLY hosted: no leftover [patch.crates-io], no vendored
    // ledger claim, no committed vendor tree; the hosted wiring is present.
    let config = read(&proj, ".cargo/config.toml");
    let toml = read(&proj, "Cargo.toml");
    assert!(
        !config.contains("[patch.crates-io]") && !toml.contains("[patch.crates-io]"),
        "leftover [patch.crates-io] breaks every --locked build (C1): {toml}\n{config}"
    );
    assert!(
        config.contains(&format!("[registries.socket-patch-{UUID_H}]")),
        "{config}"
    );
    // The hosted lock entry is the registry version, the vendored tag gone.
    assert_lock_version(&proj, &version, "vendored -> hosted");
    assert!(
        !vendor_ledger_claims(&proj, &purl),
        "the displaced vendored ledger entry must be dropped: {}",
        read(&proj, ".socket/vendor/state.json")
    );
    assert!(
        !proj.join(format!(".socket/vendor/cargo/{UUID_V}")).exists(),
        "the orphaned committed tree must be removed"
    );
    assert!(
        !proj.join(".socket/vendor/redirect-state.json").exists(),
        "hosted mode writes no ledger"
    );
    let lock_block = package_block(&read(&proj, "Cargo.lock"), DEP).unwrap_or_default();
    assert!(
        lock_block.contains("sparse+"),
        "lock points hosted: {lock_block}"
    );

    // C: fresh checkout builds under --locked (the CI contract the pre-fix
    // mixed state broke with "cannot update the lock file").
    let (fresh, home) = fresh_checkout(&proj, tmp.path(), "c");
    assert_build_ok(
        "cargo fetch --locked",
        &cargo(&fresh, &["fetch", "--locked"], &home),
    );
    assert_build_ok(
        "cargo build --locked",
        &cargo(&fresh, &["build", "--locked"], &home),
    );
    TakeoverVex {
        fresh: fresh.clone(),
        home: home.clone(),
        purl: purl.clone(),
        patched: patched.clone(),
        wired: (UUID_H, Marker::Redirected),
        displaced: UUID_V,
        server_uri: server.uri(),
    }
    .run()
    .await;

    // D: a later vendored-flow no-op must NOT emit the (removed)
    // vendor_supersedes_redirect warning (C4b: pre-fix it told the user to
    // delete the LIVE hosted ledger while the lock pointed at the sparse
    // index). Empty API + no manifest = the no-manifest no-op path.
    std::fs::remove_file(proj.join(".socket/manifest.json")).unwrap();
    let empty = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [], "canAccessPaidPatches": false,
        })))
        .mount(&empty)
        .await;
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "scan",
            "--mode",
            "vendored",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &empty.uri(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "vendored no-op failed: {stdout}\n{stderr}");
    assert!(
        !stdout.contains("vendor_supersedes_redirect")
            && !stderr.contains("vendor_supersedes_redirect"),
        "the inverted takeover warning must not fire (C4b): {stdout}\n{stderr}"
    );
}

// ── a ledger an earlier release wrote with no lock → first build → hosted takeover ──
// A release before #2577 vendored with no Cargo.lock: the ledger records no
// lock originals, and the first build then locks the TAGGED copy. The
// takeover's revert must drop that tag (back to the untagged sourceless
// entry), so the redirect finds the crate by its version and the project ends
// fully hosted and `--locked`-buildable — not a lock naming a tagged version
// nothing provides.
#[tokio::test(flavor = "multi_thread")]
async fn lockless_vendor_then_first_build_then_hosted_takeover() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let orig = std::fs::read(crate_dir.join("src/lib.rs")).unwrap();
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    stage_patch(&proj, &purl, &orig, &patched);

    let vendor = [
        "vendor",
        "--json",
        "--offline",
        "--cwd",
        proj.to_str().unwrap(),
    ];
    let (code, stdout, stderr) = run_socket(&proj, &vendor, &cargo_home);
    assert_eq!(code, 0, "vendor failed: {stdout}\n{stderr}");
    // The ledger as that release wrote it: the manifest wiring alone, no
    // lock originals.
    let ledger_path = proj.join(".socket/vendor/state.json");
    let mut ledger: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ledger_path).unwrap()).unwrap();
    for entry in ledger["entries"].as_object_mut().unwrap().values_mut() {
        let entry = entry.as_object_mut().unwrap();
        assert!(entry.remove("lock").is_some(), "{entry:?}");
        let wiring = entry["wiring"].as_array_mut().unwrap();
        wiring.retain(|w| w["kind"] != "cargo_lock_entry");
        assert_eq!(wiring.len(), 1, "{wiring:?}");
    }
    std::fs::write(&ledger_path, serde_json::to_string_pretty(&ledger).unwrap()).unwrap();
    std::fs::remove_file(proj.join("Cargo.lock")).unwrap();
    assert_build_ok(
        "first build (locks the tagged copy)",
        &cargo(&proj, &["build", "--offline"], &cargo_home),
    );
    assert_lock_version(&proj, &tagged(&version, UUID_V), "first build");

    let server = MockServer::start().await;
    let crate_bytes =
        build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched);
    mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched).await;
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &server.uri(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "hosted scan failed: {stdout}\n{stderr}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert!(
        stdout.contains("redirect_takeover_reverted_vendored"),
        "takeover warning missing: {stdout}"
    );
    assert!(
        !stdout.contains("redirect_cargo_lock_pkg_not_found"),
        "the reverted lock names the crate by its version: {stdout}"
    );
    assert_eq!(hosted_pinned(&envelope), 1, "{stdout}");
    assert_lock_version(&proj, &version, "lockless vendor -> hosted");
    let lock_block = package_block(&read(&proj, "Cargo.lock"), DEP).unwrap_or_default();
    assert!(
        lock_block.contains("sparse+"),
        "lock points hosted: {lock_block}"
    );

    let (fresh, home) = fresh_checkout(&proj, tmp.path(), "lockless");
    assert_build_ok(
        "cargo fetch --locked",
        &cargo(&fresh, &["fetch", "--locked"], &home),
    );
    assert_build_ok(
        "cargo build --locked",
        &cargo(&fresh, &["build", "--locked"], &home),
    );
}

// ── C2 / C7: hosted → vendored takeover via the plain `vendor` command ──────
// The primary migration entry point must restore the hosted pin's crates.io
// entry first (v5: from the sparse index), surface the takeover, leave the
// project PURELY
// vendored (fresh checkout builds offline under --locked), and a final
// `vendor --revert` must restore the pristine pre-hosted project.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_then_vendored_takeover_leaves_pure_vendored() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let orig = std::fs::read(crate_dir.join("src/lib.rs")).unwrap();
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    let toml_pristine = read(&proj, "Cargo.toml");
    let lock_pristine = std::fs::read(proj.join("Cargo.lock")).unwrap();

    // A: hosted redirect.
    let server = MockServer::start().await;
    let crate_bytes =
        build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched);
    mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched).await;
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &server.uri(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "hosted scan failed: {stdout}\n{stderr}");
    assert!(
        read(&proj, "Cargo.toml").contains("socket-patch-"),
        "hosted pin present"
    );

    assert!(
        !proj.join(".socket/vendor/redirect-state.json").exists(),
        "hosted mode writes no ledger"
    );

    // B: plain `vendor` over the hosted state. A manifest naming a
    // DIFFERENT patch (UUID_V) for the same purl is staged too: with a
    // hosted pin in scope, `vendor` ejects exactly the lockfile's hosted
    // patch (UUID_H) and ignores the manifest (vendoring the manifest's
    // patches takes a full `scan --mode vendored`).
    let index =
        mount_crates_index(&server, &version, &String::from_utf8_lossy(&lock_pristine)).await;
    stage_patch(&proj, &purl, &orig, &patched);
    let manifest = read(&proj, ".socket/manifest.json");

    // A checkout can also carry an older, detached ledger entry beside
    // this hosted pin. Neither eject nor scan may drop its last record
    // when the old shared copy cannot be restored.
    let ledger = proj.join(".socket/vendor/state.json");
    let stale: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    let previous = serde_json::json!({
        "version": 1, "entries": {(purl.clone()): {
            "basePurl": purl, "ecosystem": "cargo", "uuid": UUID_V,
            "record": stale["patches"][&purl], "detached": true, "wiring": [],
            "artifact": {"path": format!(".socket/vendor/cargo/{UUID_V}/{DEP}-{version}")}
        }}
    });
    std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
    std::fs::write(&ledger, previous.to_string()).unwrap();
    std::fs::remove_file(proj.join(".socket/manifest.json")).unwrap();
    let lib = crate_dir.join("src/lib.rs");
    std::fs::write(&lib, &patched).unwrap();
    let before = project_snapshot(&proj);
    let uri = server.uri();
    for eject in [true, false] {
        let (code, stdout, stderr) = if eject {
            vendor_over_hosted(&proj, &cargo_home, &server, &index)
        } else {
            run_socket_env(
                &proj,
                &[
                    "scan",
                    "--mode",
                    "vendored",
                    "--json",
                    "--yes",
                    "--api-url",
                    &uri,
                    "--org",
                    ORG,
                    "--api-token",
                    "fake",
                    "--patch-server-url",
                    &uri,
                ],
                &cargo_home,
                &[("SOCKET_CRATES_INDEX", &index)],
            )
        };
        assert_ne!(code, 0, "{stdout}{stderr}");
        assert!(
            stdout.contains("cargo_cache_restore_failed"),
            "{stdout}{stderr}"
        );
        assert!(project_snapshot(&proj) == before, "{stdout}{stderr}");
        assert_eq!(std::fs::read(&lib).unwrap(), patched);
    }
    std::fs::write(lib, &orig).unwrap();
    std::fs::remove_file(ledger).unwrap();
    std::fs::write(proj.join(".socket/manifest.json"), &manifest).unwrap();
    let (code, stdout, stderr) = vendor_over_hosted(&proj, &cargo_home, &server, &index);
    assert_eq!(code, 0, "vendor failed: {stdout}\n{stderr}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert_ejected_hosted_pin_only(&proj, &envelope, &manifest);

    // The project is FULLY vendored: the hosted Cargo.toml pin and the
    // registries block are gone, [patch.crates-io] + detached lock are in,
    // and no hosted ledger exists.
    let toml = read(&proj, "Cargo.toml");
    assert!(
        !toml.contains("socket-patch-"),
        "the hosted registry pin must be reverted (C2 — [patch.crates-io] \
         cannot apply over it and the project is unbuildable): {toml}"
    );
    assert!(
        toml.contains("[patch.crates-io]")
            && toml.contains(&format!(".socket/vendor/cargo/{UUID_H}/")),
        "the vendored wiring lives in Cargo.toml: {toml}"
    );
    let config = read(&proj, ".cargo/config.toml");
    assert!(!config.contains("[patch.crates-io]"), "{config}");
    assert!(
        !config.contains("[registries.socket-patch-"),
        "the now-unused registries block must be dropped: {config}"
    );
    assert!(
        !proj.join(".socket/vendor/redirect-state.json").exists(),
        "no hosted ledger may exist: {}",
        read(&proj, ".socket/vendor/redirect-state.json")
    );
    let lock_block = package_block(&read(&proj, "Cargo.lock"), DEP).unwrap_or_default();
    assert!(
        !lock_block.contains("source ="),
        "vendored lock entry is detached: {lock_block}"
    );
    assert_lock_version(&proj, &tagged(&version, UUID_H), "hosted -> vendored");

    // C: the vendored contract — fresh checkout, EMPTY home, offline locked
    // build (pre-fix: "no matching package named cfg-if found"). The
    // ejected hosted patch attests; the manifest-only one never does.
    let (fresh, home) = fresh_checkout(&proj, tmp.path(), "c");
    assert_build_ok(
        "cargo build --locked --offline (vendored fresh checkout)",
        &cargo(&fresh, &["build", "--locked", "--offline"], &home),
    );
    TakeoverVex {
        fresh: fresh.clone(),
        home: home.clone(),
        purl: purl.clone(),
        patched: patched.clone(),
        wired: (UUID_H, Marker::Vendored),
        displaced: UUID_V,
        server_uri: server.uri(),
    }
    .run()
    .await;

    // D: revert restores the PRISTINE pre-hosted project — the crates.io
    // lock fragment (not a dead grant-tokenized sparse URL) and the plain
    // Cargo.toml dep.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "revert failed: {stdout}\n{stderr}");
    assert_eq!(
        std::fs::read(proj.join("Cargo.lock")).unwrap(),
        lock_pristine,
        "Cargo.lock restored byte-identical to the pre-hosted pristine"
    );
    assert_eq!(read(&proj, "Cargo.toml"), toml_pristine);
    assert!(
        !read(&proj, ".cargo/config.toml").contains("[patch.crates-io]")
            && !read(&proj, "Cargo.toml").contains("[patch.crates-io]"),
        "vendored wiring gone after revert"
    );
}

// ── C3: double takeover A→B→A must preserve the crates.io lock originals ────
// vendored → hosted → vendored again: the vendored ledger must carry the
// PRISTINE crates.io source+checksum (pre-fix it silently recorded the hosted
// sparse-index URL + patched checksum as the "originals"), and a final revert
// must restore the byte-identical pristine lock.
#[tokio::test(flavor = "multi_thread")]
async fn double_takeover_a_b_a_preserves_lock_originals() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let orig = std::fs::read(crate_dir.join("src/lib.rs")).unwrap();
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    stage_patch(&proj, &purl, &orig, &patched);
    let toml_pristine = read(&proj, "Cargo.toml");
    let lock_pristine = std::fs::read(proj.join("Cargo.lock")).unwrap();
    // Inline for lock v2+, `[metadata]` for v1.
    let pristine_checksum = cargo_e2e_matrix::parse_lock(&String::from_utf8_lossy(&lock_pristine))
        .into_iter()
        .find(|p| p.name == DEP)
        .and_then(|p| p.checksum)
        .expect("pristine lock has a checksum");

    // A: vendor.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "vendor failed: {stdout}\n{stderr}");

    // B: hosted takeover.
    let server = MockServer::start().await;
    let crate_bytes =
        build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched);
    mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched).await;
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &server.uri(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "hosted scan failed: {stdout}\n{stderr}");

    // A again: vendor back (restoring the hosted pin's crates.io entry
    // first). The hosted pin is in scope, so plain `vendor` ejects the
    // lockfile's hosted patch (UUID_H); the manifest's UUID_V is ignored.
    let index =
        mount_crates_index(&server, &version, &String::from_utf8_lossy(&lock_pristine)).await;
    let manifest = read(&proj, ".socket/manifest.json");
    let (code, stdout, stderr) = vendor_over_hosted(&proj, &cargo_home, &server, &index);
    assert_eq!(code, 0, "re-vendor failed: {stdout}\n{stderr}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert_ejected_hosted_pin_only(&proj, &envelope, &manifest);

    // The vendored ledger's lock originals are the PRISTINE crates.io values
    // — the only offline-recoverable home of the registry checksum.
    let state: serde_json::Value =
        serde_json::from_str(&read(&proj, ".socket/vendor/state.json")).unwrap();
    let entry = &state["entries"][&purl];
    assert_eq!(
        entry["lock"]["source"], "registry+https://github.com/rust-lang/crates.io-index",
        "C3: the ledger must keep the crates.io source, not the hosted sparse \
         index: {entry}"
    );
    assert_eq!(
        entry["lock"]["checksum"],
        pristine_checksum.as_str(),
        "C3: the ledger must keep the registry tarball checksum: {entry}"
    );

    // The vendored contract still holds after the round trip, and the lock
    // names the ejected hosted patch, now vendored (tagged), not the
    // manifest's original vendored one.
    assert_lock_version(&proj, &tagged(&version, UUID_H), "A -> B -> A");
    let (fresh, home) = fresh_checkout(&proj, tmp.path(), "aba");
    assert_build_ok(
        "cargo build --locked --offline (A->B->A fresh checkout)",
        &cargo(&fresh, &["build", "--locked", "--offline"], &home),
    );
    TakeoverVex {
        fresh: fresh.clone(),
        home: home.clone(),
        purl: purl.clone(),
        patched: patched.clone(),
        wired: (UUID_H, Marker::Vendored),
        displaced: UUID_V,
        server_uri: server.uri(),
    }
    .run()
    .await;

    // Revert: byte-identical pristine lock + Cargo.toml, no residue.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "revert failed: {stdout}\n{stderr}");
    assert_eq!(
        std::fs::read(proj.join("Cargo.lock")).unwrap(),
        lock_pristine,
        "the documented byte-identical pre-vendor Cargo.lock restore (C3)"
    );
    assert_eq!(read(&proj, "Cargo.toml"), toml_pristine);
    let config = read(&proj, ".cargo/config.toml");
    assert!(!config.contains("[patch.crates-io]"), "{config}");
    assert!(
        !proj.join(".cargo").exists(),
        "no .cargo/ residue: {config}"
    );
}

// ── FAIL CLOSED: vendoring over an unrestorable hosted pin refuses ─────────
// When the hosted pin cannot be ejected (`--offline`: no patch record; online
// with an index that cannot re-resolve the crates.io entry), the vendor run
// must refuse the purl with an actionable error
// instead of creating the mixed unbuildable state and reporting success. The
// cargo backend's `hosted_redirect_live` guard backstops a half-reverted
// project whose lock is back on crates.io but whose manifest still pins.
#[tokio::test(flavor = "multi_thread")]
async fn vendor_over_unrestorable_hosted_pin_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let orig = std::fs::read(crate_dir.join("src/lib.rs")).unwrap();
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    // Kept for the second arm: the pristine crates.io lock a checkout
    // restores over the redirected one.
    let pristine_lock = std::fs::read_to_string(proj.join("Cargo.lock")).unwrap();

    let server = MockServer::start().await;
    let crate_bytes =
        build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched);
    mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched).await;
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &server.uri(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "hosted scan failed: {stdout}\n{stderr}");

    assert!(!proj.join(".socket/vendor/redirect-state.json").exists());
    let toml_before = read(&proj, "Cargo.toml");
    let lock_before = read(&proj, "Cargo.lock");

    stage_patch(&proj, &purl, &orig, &patched);
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--patch-server-url",
            server.uri().as_str(),
            "--cwd",
            proj.to_str().unwrap(),
        ],
        &cargo_home,
    );
    // With a hosted pin in scope, plain `vendor` ejects that pin (the staged
    // manifest is ignored), and an offline eject cannot fetch its record:
    // refused up front, before any restore.
    assert_eq!(code, 1, "must fail closed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("offline_eject_unavailable") && stdout.contains("without --offline"),
        "actionable offline refusal missing: {stdout}"
    );
    assert_eq!(read(&proj, "Cargo.toml"), toml_before);
    assert_eq!(read(&proj, "Cargo.lock"), lock_before);

    // Online, but the crates.io entry cannot be re-resolved (the index has
    // no row for the crate): the eject's upstream restore refuses the pin
    // with the checkout remedy instead of creating the mixed unbuildable
    // state.
    let (code, stdout, stderr) = vendor_over_hosted(
        &proj,
        &cargo_home,
        &server,
        &format!("{}/no-such-index", server.uri()),
    );
    assert_eq!(code, 1, "must fail closed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("redirect_revert_failed") && stdout.contains("git checkout --"),
        "actionable refusal (with the checkout remedy) missing: {stdout}"
    );
    // Nothing was half-applied: the hosted wiring is untouched and no
    // vendored artifact/wiring was created.
    assert_eq!(read(&proj, "Cargo.toml"), toml_before);
    assert_eq!(read(&proj, "Cargo.lock"), lock_before);
    assert!(!read(&proj, ".cargo/config.toml").contains("[patch.crates-io]"));
    assert!(!read(&proj, "Cargo.toml").contains("[patch.crates-io]"));
    assert!(!vendor_ledger_claims(&proj, &purl));

    // The half-reverted state this guard really exists for: the lock is
    // back on crates.io (restored from version control, or re-resolved)
    // while the manifest pin survives — here in the TABLE form the hosted
    // rewriter writes for a `[dependencies.<crate>]` declaration, which a
    // `<name> = { … }` probe reads as "not redirected".
    let registry = toml_before
        .split("registry = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the hosted scan pinned a socket-patch registry")
        .to_string();
    assert!(registry.starts_with("socket-patch-"), "{registry}");
    std::fs::write(proj.join("Cargo.lock"), &pristine_lock).unwrap();
    std::fs::write(
        proj.join("Cargo.toml"),
        format!(
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies.{DEP}]\nversion = \"1.0\"\nregistry = \"{registry}\"\n"
        ),
    )
    .unwrap();
    let table_toml = read(&proj, "Cargo.toml");
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
        &cargo_home,
    );
    assert_eq!(
        code, 1,
        "the table-form pin must fail closed too: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("hosted_redirect_live"),
        "actionable refusal code missing: {stdout}"
    );
    assert!(
        stdout.contains("socket-patch rollback")
            || stdout.contains("git checkout -- Cargo.toml Cargo.lock"),
        "the refusal names the v5 remedy, not a ledger: {stdout}"
    );
    assert!(
        !stdout.contains("redirect-state.json"),
        "no ledger is named: {stdout}"
    );
    assert_eq!(read(&proj, "Cargo.toml"), table_toml);
    assert_eq!(read(&proj, "Cargo.lock"), pristine_lock);
    assert!(!vendor_ledger_claims(&proj, &purl));
}

/// How many hosted pins a `scan --mode hosted --json` run wrote (or would
/// write, on a dry run): its `applied` / `verified` events with
/// `details.mode: "hosted"`.
fn hosted_pinned(env: &serde_json::Value) -> u64 {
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

// ── #1020: a takeover the hosted rewriter refuses keeps the vendored patch ──
// Vendored mode accepts every Cargo.toml spelling of the dependency (it never
// edits the dependency line); the hosted cargo rewriter refuses some
// (`redirect_cargo_toml_dep_unrewritable`). A vendored → hosted takeover over
// such a spelling must leave the purl VENDORED, byte for byte (wiring, ledger
// entry and committed copy), and the dry run must preview exactly that, not
// `redirect_would_revert_vendored` + `redirected: 1`.
#[tokio::test(flavor = "multi_thread")]
async fn takeover_over_unrewritable_spelling_keeps_vendored() {
    for (tag, spelling) in [
        ("multi-line-literal", format!("{DEP} = '''1.0'''\n")),
        ("multi-line-basic", format!("{DEP} = \"\"\"1.0\"\"\"\n")),
        // `registry = "crates-io"` (#386), an inline table whose array
        // wraps lines, dotted keys and a literal-string version (#757) were
        // cases here until hosted mode pinned them.
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
            return;
        };
        let toml = read(&proj, "Cargo.toml").replace(&format!("{DEP} = \"1.0\"\n"), &spelling);
        assert!(toml.contains(&spelling), "{tag}: {toml}");
        std::fs::write(proj.join("Cargo.toml"), toml).unwrap();
        std::fs::write(
            proj.join("src/main.rs"),
            format!(
                "fn main() {{ println!(\"M:{{}}\", {}::socket_patched()); }}\n",
                DEP.replace('-', "_")
            ),
        )
        .unwrap();
        let purl = format!("pkg:cargo/{DEP}@{version}");
        let orig = std::fs::read(crate_dir.join("src/lib.rs")).unwrap();
        let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
        stage_patch(&proj, &purl, &orig, &patched);

        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
            &cargo_home,
        );
        assert_eq!(code, 0, "{tag}: vendor failed: {stdout}\n{stderr}");
        assert!(vendor_ledger_claims(&proj, &purl), "{tag}: vendored");
        assert_build_ok(
            &format!("{tag}: vendored cargo build --locked --offline"),
            &cargo(
                &proj,
                &["build", "--locked", "--offline", "-q"],
                &cargo_home,
            ),
        );

        let server = MockServer::start().await;
        let crate_bytes =
            build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched);
        mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched).await;
        let uri = server.uri();
        let hosted_args = [
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &uri,
            "--org",
            ORG,
            "--api-token",
            "fake",
        ];
        let before = project_snapshot(&proj);
        let dry: Vec<&str> = hosted_args.iter().copied().chain(["--dry-run"]).collect();
        let (dry_code, dry_out, stderr) = run_socket(&proj, &dry, &cargo_home);
        let dry_env: serde_json::Value = serde_json::from_str(&dry_out)
            .unwrap_or_else(|e| panic!("{tag}: dry-run json ({e}): {dry_out}\n{stderr}"));
        assert_eq!(hosted_pinned(&dry_env), 0, "{tag}: {dry_out}");
        assert!(
            !dry_out.contains("redirect_would_revert_vendored"),
            "{tag}: the dry run must not preview a takeover the wet run refuses: {dry_out}"
        );
        assert!(
            dry_out.contains("redirect_takeover_kept_vendored")
                && dry_out.contains("redirect_cargo_toml_dep_unrewritable"),
            "{tag}: the dry run previews the refusal: {dry_out}"
        );
        assert!(project_snapshot(&proj) == before, "{tag}: dry run wrote");

        let (code, stdout, stderr) = run_socket(&proj, &hosted_args, &cargo_home);
        let env: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("{tag}: wet json ({e}): {stdout}\n{stderr}"));
        assert_eq!(code, dry_code, "{tag}: dry run and wet run agree: {stdout}");
        assert_eq!(env["status"], dry_env["status"], "{tag}: {stdout}");
        assert_eq!(hosted_pinned(&env), 0, "{tag}: {stdout}");
        assert!(
            !stdout.contains("redirect_takeover_unpatched")
                && !stdout.contains("redirect_takeover_reverted_vendored"),
            "{tag}: the vendored patch must not be reverted: {stdout}"
        );
        assert!(
            stdout.contains("redirect_takeover_kept_vendored")
                && stdout.contains("redirect_cargo_toml_dep_unrewritable"),
            "{tag}: the refusal is reported: {stdout}"
        );
        let after = project_snapshot(&proj);
        let changed: Vec<&String> = before
            .keys()
            .chain(after.keys())
            .filter(|k| before.get(*k) != after.get(*k))
            .collect();
        assert!(
            changed.is_empty(),
            "{tag}: a refused takeover leaves the vendored project byte for byte: {changed:?}\n{stdout}"
        );
        // A fresh checkout still builds the PATCHED crate.
        let (fresh, home) = fresh_checkout(&proj, tmp.path(), tag);
        assert_build_ok(
            &format!("{tag}: fresh cargo build --locked"),
            &cargo(&fresh, &["build", "--locked", "-q"], &home),
        );
    }
}

/// The batch request bodies `server` received that name `needle`.
async fn batch_requests_naming(server: &MockServer, needle: &str) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path().ends_with("/patches/batch"))
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .filter(|body| body.contains(needle))
        .collect()
}

// ── #2577: a Cargo project with no Cargo.lock ───────────────────────────────
// With no lock, the crawl reports every crate in cargo's registry cache,
// which holds what other projects built. Hosted and vendored mode wire a
// version into the project, so they leave those crates out: one warning, no
// question to the patch API, nothing written. `get` and `vendor`, which name
// the crate themselves, are refused by the backends. With a lock the same
// commands patch the crate.
#[tokio::test(flavor = "multi_thread")]
async fn lockless_project_is_left_alone_by_hosted_and_vendored_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let orig = std::fs::read(crate_dir.join("src/lib.rs")).unwrap();
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    let lock = std::fs::read(proj.join("Cargo.lock")).unwrap();
    std::fs::remove_file(proj.join("Cargo.lock")).unwrap();

    let server = MockServer::start().await;
    let crate_bytes =
        build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched);
    mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched).await;
    let uri = server.uri();
    let api = [
        "--cwd",
        proj.to_str().unwrap(),
        "--api-url",
        uri.as_str(),
        "--org",
        ORG,
        "--api-token",
        "fake",
    ];
    let before = project_snapshot(&proj);
    let untouched = |tag: &str, stdout: &str| {
        let after = project_snapshot(&proj);
        let changed: Vec<&String> = before
            .keys()
            .chain(after.keys())
            .filter(|k| before.get(*k) != after.get(*k))
            .collect();
        assert!(changed.is_empty(), "{tag}: wrote {changed:?}\n{stdout}");
    };

    for mode in ["hosted", "vendored"] {
        for dry in [true, false] {
            let tag = format!("scan --mode {mode} dry={dry}");
            let mut args = vec!["scan", "--mode", mode, "--json", "--yes"];
            args.extend(api);
            if dry {
                args.push("--dry-run");
            }
            let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
            assert_eq!(code, 0, "{tag}: {stdout}\n{stderr}");
            let env: serde_json::Value = serde_json::from_str(&stdout)
                .unwrap_or_else(|e| panic!("{tag}: json ({e}): {stdout}\n{stderr}"));
            let codes = warning_codes(&env);
            assert_eq!(
                codes.iter().filter(|c| *c == "cargo_no_lockfile").count(),
                1,
                "{tag}: one warning: {stdout}"
            );
            let detail = env["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["code"] == "cargo_no_lockfile")
                .and_then(|w| w["detail"].as_str().or(w["message"].as_str()))
                .unwrap_or_default()
                .to_string();
            assert!(
                detail.contains("cargo generate-lockfile")
                    && detail.contains("The 1 crate in cargo's registry cache"),
                "{tag}: {stdout}"
            );
            assert!(
                !stdout.contains("\"applied\"") || env["summary"]["applied"] == 0,
                "{tag}: nothing applied: {stdout}"
            );
            assert_eq!(hosted_pinned(&env), 0, "{tag}: {stdout}");
            untouched(&tag, &stdout);
        }
    }
    assert!(
        batch_requests_naming(&server, DEP).await.is_empty(),
        "the cached crate is never sent to the patch API"
    );

    // A human run says it once, on one line of text.
    let mut args = vec!["scan", "--mode", "vendored", "--yes"];
    args.extend(api);
    let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let said = format!("{stdout}\n{stderr}");
    assert_eq!(
        said.matches("cargo generate-lockfile").count(),
        1,
        "human output: {said}"
    );
    assert!(
        said.contains("No packages found (see the warning).") && !said.contains("install first"),
        "an install is not the fix: {said}"
    );
    untouched("human scan", &said);

    // An empty lock and an unreadable manifest call for different
    // repairs. Neither gives a reason to look up the cached crate.
    let manifest = std::fs::read(proj.join("Cargo.toml")).unwrap();
    std::fs::write(proj.join("Cargo.lock"), "version = 4\n").unwrap();
    for (file, advice) in [
        ("Cargo.lock", "repair Cargo.lock"),
        ("Cargo.toml", "Repair Cargo.toml"),
    ] {
        if file == "Cargo.toml" {
            std::fs::remove_file(proj.join("Cargo.lock")).unwrap();
            std::fs::write(proj.join(file), [0xff, 0xfe]).unwrap();
        }
        let before = project_snapshot(&proj);
        let mut args = vec!["scan", "--mode", "vendored", "--yes", "--json"];
        args.extend(api);
        let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
        assert_eq!(code, 0, "{file}: {stdout}\n{stderr}");
        assert!(
            stdout.contains(advice) && !stdout.contains("cargo generate-lockfile"),
            "{file}: {stdout}"
        );
        assert_eq!(project_snapshot(&proj), before, "{file}: {stdout}");
    }
    std::fs::write(proj.join("Cargo.toml"), manifest).unwrap();
    assert!(batch_requests_naming(&server, DEP).await.is_empty());

    // The multi-directory scan batches its lookups before each project
    // runs. That batch must exclude the unscoped registry cache too.
    let sibling = proj.join("other");
    std::fs::create_dir(&sibling).unwrap();
    std::fs::write(sibling.join("package.json"), "{}").unwrap();
    let mut args = vec!["scan", "--mode", "hosted", "--yes", ".", "other"];
    args.extend(api);
    let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        batch_requests_naming(&server, DEP).await.is_empty(),
        "{stdout}\n{stderr}"
    );
    std::fs::remove_dir_all(&sibling).unwrap();
    untouched("multi-directory scan", &stdout);

    let mut args = vec!["scan", "--mode", "vendored", "--yes", "--prune"];
    args.extend(api);
    let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stderr.contains("--prune skipped") && !stderr.contains("no installed packages"),
        "{stderr}"
    );
    untouched("prune", &stdout);

    // `get` names the crate itself, so the backends answer.
    // The hosted refusal is a warning; the vendored one fails the crate.
    for (mode, want, exit) in [
        ("hosted", "redirect_cargo_no_lockfile", 0),
        ("vendored", "cargo_no_lockfile", 1),
    ] {
        let mut args = vec!["get", UUID_H, "--mode", mode, "--json", "--yes"];
        args.extend(api);
        let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
        assert!(
            stdout.contains(want) && stdout.contains("cargo generate-lockfile"),
            "get --mode {mode} (exit {code}): {stdout}\n{stderr}"
        );
        assert_eq!(code, exit, "get --mode {mode}: {stdout}\n{stderr}");
        let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
        assert_eq!(hosted_pinned(&env), 0, "{stdout}");
        assert_eq!(env["summary"]["applied"], 0, "{stdout}");
        untouched(&format!("get --mode {mode}"), &stdout);
    }

    // #480: the user overrides the crate with a `[patch.crates-io]` path
    // entry. A scan leaves the lockless project out before the rewriter
    // sees it; `get` reaches the rewriter, which reads the override and
    // refuses to replace it rather than ask for a lock (with a lock, the
    // crawl never finds an overridden crate).
    let manifest = read(&proj, "Cargo.toml");
    std::fs::create_dir_all(proj.join("local-dep/src")).unwrap();
    std::fs::write(
        proj.join("local-dep/Cargo.toml"),
        format!("[package]\nname = \"{DEP}\"\nversion = \"{version}\"\nedition = \"2018\"\n"),
    )
    .unwrap();
    std::fs::write(proj.join("local-dep/src/lib.rs"), "pub fn user_fork() {}\n").unwrap();
    let config = proj.join(".cargo/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    for (target, table) in [
        (proj.join("Cargo.toml"), "[patch.crates-io]"),
        (
            config.clone(),
            "[patch.\"https://github.com/rust-lang/crates.io-index\"]",
        ),
    ] {
        let original = std::fs::read_to_string(&target).unwrap_or_default();
        let overridden = format!("{original}\n{table}\n{DEP} = {{ path = \"local-dep\" }}\n");
        std::fs::write(&target, overridden).unwrap();
        let before = project_snapshot(&proj);
        // Even after consent, the rewriter must keep the user's override.
        for (flags, want, exit) in [
            (&[][..], "user_patch_conflict", 1),
            (
                &["--allow-patch-conflicts"][..],
                "redirect_cargo_dep_overridden",
                0,
            ),
        ] {
            let mut args = vec!["get", UUID_H, "--mode", "hosted", "--json", "--yes"];
            args.extend(flags);
            args.extend(api);
            let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
            assert_eq!(code, exit, "{table} {flags:?}: {stdout}\n{stderr}");
            let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
            if flags.is_empty() {
                assert_eq!(env["error"]["code"], want, "{table}: {stdout}");
            } else {
                assert_eq!(
                    warning_codes(&env),
                    ["user_patch_override", want],
                    "{table}: {stdout}"
                );
                assert_eq!(hosted_pinned(&env), 0, "{table}: {stdout}");
                assert_eq!(env["summary"]["applied"], 0, "{table}: {stdout}");
            }
            assert_eq!(project_snapshot(&proj), before, "{table}: {stdout}");
        }
        if target == config {
            std::fs::remove_file(&config).unwrap();
        } else {
            std::fs::write(&target, &manifest).unwrap();
        }
    }
    std::fs::remove_dir_all(proj.join(".cargo")).unwrap();
    std::fs::remove_dir_all(proj.join("local-dep")).unwrap();

    // With the lock back, the same scan vendors the crate.
    std::fs::write(proj.join("Cargo.lock"), &lock).unwrap();
    let mut args = vec!["scan", "--mode", "vendored", "--json", "--yes"];
    args.extend(api);
    let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        !stdout.contains("cargo_no_lockfile") && vendor_ledger_claims(&proj, &purl),
        "locked: {stdout}"
    );
    assert_eq!(batch_requests_naming(&server, DEP).await.len(), 1);
}

/// A missing Cargo lock does not explain the empty npm install beside it.
#[tokio::test]
async fn lockless_empty_cache_keeps_the_install_hint_for_other_projects() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("cargo-home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let server = MockServer::start().await;
    for mixed in [false, true] {
        if mixed {
            std::fs::write(
                root.join("package.json"),
                r#"{"dependencies":{"example":"1"}}"#,
            )
            .unwrap();
        }
        for (lock, advice) in [
            (None, "cargo generate-lockfile"),
            (Some("version = 4\n"), "repair Cargo.lock"),
        ] {
            if let Some(text) = lock {
                std::fs::write(root.join("Cargo.lock"), text).unwrap();
            }
            let (code, out, err) = run_socket(
                root,
                &[
                    "scan",
                    "--mode",
                    "hosted",
                    "--yes",
                    "--api-url",
                    &server.uri(),
                    "--org",
                    ORG,
                    "--api-token",
                    "fake",
                ],
                &home,
            );
            assert_eq!(code, 0, "{out}\n{err}");
            let said = format!("{out}\n{err}");
            assert!(said.contains(advice), "{said}");
            assert_eq!(said.contains("install first"), mixed, "{said}");
        }
        std::fs::remove_file(root.join("Cargo.lock")).unwrap();
    }
}

/// A manifest record still reaches the backend without a cached crate.
#[test]
fn lockless_vendor_refuses_an_uncached_crate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("cargo-home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let purl = "pkg:cargo/cfg-if@1.0.4";
    stage_patch(root, purl, b"before", b"after");
    let (code, out, err) = run_socket(root, &["vendor", "--json", "--offline"], &home);
    assert_eq!(code, 1, "{out}\n{err}");
    let env: serde_json::Value = serde_json::from_str(&out).expect("json envelope");
    let event = &env["events"][0];
    assert_eq!(event["purl"], purl, "{out}");
    assert_eq!(event["action"], "failed", "{out}");
    assert_eq!(event["errorCode"], "cargo_no_lockfile", "{out}");
    assert!(!vendor_ledger_claims(root, purl));
}

// ── #2577: wiring a project already has keeps working without a lock ────────
// A library that keeps Cargo.lock out of version control has none on a fresh
// clone. A crate it vendored (with a lock) stays in sync there: `vendor`,
// `vendor --check`, a second scan and the build all work, the scan only
// warns, and `vendor --revert` undoes it. A hosted pin is left in place.
#[tokio::test(flavor = "multi_thread")]
async fn existing_wiring_survives_a_missing_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let orig = std::fs::read(crate_dir.join("src/lib.rs")).unwrap();
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
    let pristine = project_snapshot(&proj);
    let server = MockServer::start().await;
    let crate_bytes =
        build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched);
    mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched).await;
    let uri = server.uri();
    let api = [
        "--cwd",
        proj.to_str().unwrap(),
        "--api-url",
        uri.as_str(),
        "--org",
        ORG,
        "--api-token",
        "fake",
    ];
    let scan = |mode: &'static str| {
        let mut args = vec!["scan", "--mode", mode, "--json", "--yes"];
        args.extend(api);
        run_socket(&proj, &args, &cargo_home)
    };

    // Vendored with a lock, then the lock is gone (the fresh clone).
    let (code, stdout, stderr) = scan("vendored");
    assert_eq!(code, 0, "vendored scan: {stdout}\n{stderr}");
    assert!(vendor_ledger_claims(&proj, &purl), "{stdout}");
    std::fs::remove_file(proj.join("Cargo.lock")).unwrap();
    let vendored = project_snapshot(&proj);
    let same = |tag: &str, out: &str| {
        let after = project_snapshot(&proj);
        let changed: Vec<&String> = vendored
            .keys()
            .chain(after.keys())
            .filter(|k| vendored.get(*k) != after.get(*k))
            .collect();
        assert!(changed.is_empty(), "{tag}: changed {changed:?}\n{out}");
    };

    let (code, stdout, stderr) = scan("vendored");
    assert_eq!(code, 0, "second scan: {stdout}\n{stderr}");
    let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert!(
        warning_codes(&env).iter().any(|c| c == "cargo_no_lockfile"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("vendor_ledger_entry_unwired")
            && env["summary"]["failed"] == 0
            && stdout.contains("already_vendored"),
        "the vendored crate is still found and in sync: {stdout}"
    );
    same("second scan", &stdout);

    // Restoring the original manifest left the ledger and copy behind
    // without any corresponding patch entry. Do not silently rewire it.
    std::fs::write(proj.join("Cargo.toml"), &pristine["Cargo.toml"]).unwrap();
    let before = project_snapshot(&proj);
    let requests = batch_requests_naming(&server, DEP).await.len();
    let (code, stdout, stderr) = scan("vendored");
    assert_eq!(code, 0, "unwired ledger entry: {stdout}\n{stderr}");
    assert!(
        stdout.contains("no matching") && stdout.contains("cargo_no_lockfile"),
        "{stdout}"
    );
    assert_eq!(batch_requests_naming(&server, DEP).await.len(), requests);
    assert_eq!(project_snapshot(&proj), before);
    std::fs::write(proj.join("Cargo.toml"), &vendored["Cargo.toml"]).unwrap();

    for args in [
        vec!["vendor", "--json", "--offline"],
        vec!["vendor", "--check", "--json"],
    ] {
        let tag = args.join(" ");
        let mut args = args;
        args.extend(["--cwd", proj.to_str().unwrap()]);
        let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
        assert_eq!(code, 0, "{tag}: {stdout}\n{stderr}");
        assert!(!stdout.contains("cargo_no_lockfile"), "{tag}: {stdout}");
        same(&tag, &stdout);
    }

    // The build compiles the vendored copy and writes the lock for it.
    assert_build_ok(
        "build without a committed lock",
        &cargo(&proj, &["build", "--offline"], &cargo_home),
    );
    assert_lock_version(&proj, &tagged(&version, UUID_H), "first build");
    std::fs::remove_file(proj.join("Cargo.lock")).unwrap();

    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
        &cargo_home,
    );
    assert_eq!(code, 0, "vendor --revert: {stdout}\n{stderr}");
    assert!(!vendor_ledger_claims(&proj, &purl), "{stdout}");
    assert_eq!(
        read(&proj, "Cargo.toml").as_bytes(),
        pristine["Cargo.toml"].as_slice(),
        "the manifest is back"
    );

    // A hosted pin written with the lock stays as it is once the lock is gone.
    std::fs::write(proj.join("Cargo.lock"), &pristine["Cargo.lock"]).unwrap();
    let (code, stdout, stderr) = scan("hosted");
    assert_eq!(code, 0, "hosted scan: {stdout}\n{stderr}");
    let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert_eq!(hosted_pinned(&env), 1, "{stdout}");
    std::fs::remove_file(proj.join("Cargo.lock")).unwrap();
    let pinned = (read(&proj, "Cargo.toml"), read(&proj, ".cargo/config.toml"));
    assert!(
        pinned.0.contains("registry = \"socket-patch-"),
        "{}",
        pinned.0
    );
    let (code, stdout, stderr) = scan("hosted");
    assert_eq!(code, 0, "hosted scan, no lock: {stdout}\n{stderr}");
    let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert!(
        warning_codes(&env).iter().any(|c| c == "cargo_no_lockfile"),
        "{stdout}"
    );
    assert!(
        stdout.contains("existing hosted pins were not checked"),
        "{stdout}"
    );
    assert_eq!(hosted_pinned(&env), 0, "{stdout}");
    assert_eq!(
        (read(&proj, "Cargo.toml"), read(&proj, ".cargo/config.toml")),
        pinned,
        "the pin is left in place: {stdout}"
    );

    // `get` names the patch again: hosted mode does nothing more with the
    // pin until a lock exists. It is left as it is, and the warning says so.
    let mut args = vec!["get", UUID_H, "--mode", "hosted", "--json", "--yes"];
    args.extend(api);
    let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
    assert_eq!(code, 0, "get, pinned, no lock: {stdout}\n{stderr}");
    let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert_eq!(hosted_pinned(&env), 0, "{stdout}");
    assert_eq!(
        warning_codes(&env),
        vec!["redirect_cargo_no_lockfile".to_string()],
        "{stdout}"
    );
    assert!(
        stdout.contains("pin already in Cargo.toml is left as it is"),
        "{stdout}"
    );
    assert_eq!(
        (read(&proj, "Cargo.toml"), read(&proj, ".cargo/config.toml")),
        pinned,
        "get leaves the pin in place: {stdout}"
    );
    assert!(!proj.join("Cargo.lock").exists(), "no lock is written");

    // The managed table is still present but its index was lost. Cargo
    // cannot generate a lock until the exact patch restores that setting.
    let header = format!("[registries.socket-patch-{UUID_H}]\n");
    std::fs::write(proj.join(".cargo/config.toml"), &header).unwrap();
    let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
    assert_eq!(code, 0, "get, index lost: {stdout}\n{stderr}");
    let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert!(stdout.contains("was put back"), "{stdout}");
    assert_eq!(hosted_pinned(&env), 0, "not confirmed: {stdout}");
    assert_eq!(
        (read(&proj, "Cargo.toml"), read(&proj, ".cargo/config.toml")),
        pinned
    );
    assert!(!proj.join("Cargo.lock").exists(), "no lock is written");

    // The registry's definition lost (a config file left out of the
    // commit): cargo cannot load the manifest then, so not even
    // `cargo generate-lockfile` runs. `get` puts the definition back and
    // leaves the pin unconfirmed; cargo can then write the lock.
    std::fs::remove_file(proj.join(".cargo/config.toml")).unwrap();
    let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
    assert_eq!(code, 0, "get, definition lost: {stdout}\n{stderr}");
    let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert_eq!(
        warning_codes(&env),
        vec!["redirect_cargo_no_lockfile".to_string()],
        "{stdout}"
    );
    assert!(stdout.contains("was put back"), "{stdout}");
    assert_eq!(hosted_pinned(&env), 0, "not confirmed: {stdout}");
    assert_eq!(
        (read(&proj, "Cargo.toml"), read(&proj, ".cargo/config.toml")),
        pinned,
        "the definition is back as it was: {stdout}"
    );
    assert!(!proj.join("Cargo.lock").exists(), "no lock is written");

    // A new member also declares the crate, without the pin. Recovery
    // still restores the root's registry without wiring the member.
    let root = format!("{}\n[workspace]\nmembers = [\"member\"]\n", pinned.0);
    let member = format!(
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\n[dependencies]\n{DEP} = \"1\"\n"
    );
    std::fs::create_dir_all(proj.join("member/src")).unwrap();
    std::fs::write(proj.join("member/src/lib.rs"), "").unwrap();
    std::fs::write(proj.join("Cargo.toml"), &root).unwrap();
    std::fs::write(proj.join("member/Cargo.toml"), &member).unwrap();
    std::fs::remove_file(proj.join(".cargo/config.toml")).unwrap();
    let (code, stdout, stderr) = run_socket(&proj, &args, &cargo_home);
    assert_eq!(code, 0, "get, new member: {stdout}\n{stderr}");
    let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
    assert!(stdout.contains("was put back"), "{stdout}");
    assert_eq!(hosted_pinned(&env), 0, "not confirmed: {stdout}");
    assert_eq!(read(&proj, ".cargo/config.toml"), pinned.1);
    assert_eq!(read(&proj, "Cargo.toml"), root);
    assert_eq!(read(&proj, "member/Cargo.toml"), member);
    assert!(!proj.join("Cargo.lock").exists(), "no lock is written");
}

/// An agent-mode patch leaves the crate's copy in the shared registry cache
/// patched, and `scan --mode vendored` then takes the crate over: the
/// record moves from the manifest to the vendor ledger, and vendoring
/// leaves the cache copy alone. Each way of undoing the vendored patch
/// restores that copy from the ledger's record before it drops the entry,
/// so another project on the machine that locks the crate builds the
/// upstream source again.
///
/// With `.socket/blobs` gone (what a `scan --prune` takeover leaves) the
/// original bytes are downloaded. Offline they cannot be, and the undo
/// then fails with the entry, the wiring and the patched copy all in
/// place, for a retry to restore.
///
/// REGRESSION (#2658): `rollback`, `remove` and `vendor --revert` all
/// exited 0 with the cache copy still patched and nothing left to restore
/// it from.
#[tokio::test(flavor = "multi_thread")]
async fn agent_then_vendored_takeover_undo_restores_the_cache_copy() {
    for (undo, blobs_kept) in [
        ("rollback", true),
        ("remove", true),
        ("vendor-revert", true),
        ("rollback", false),
        ("remove", false),
        ("vendor-revert", false),
    ] {
        let tag = format!("{undo}, blobs {}", if blobs_kept { "kept" } else { "gone" });
        let tmp = tempfile::tempdir().unwrap();
        let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
            return;
        };
        let purl = format!("pkg:cargo/{DEP}@{version}");
        let lib = crate_dir.join("src/lib.rs");
        let server = MockServer::start().await;
        let uri = server.uri();
        let (orig, patched) =
            agent_then_vendored_takeover(&tmp, &proj, &cargo_home, &version, &crate_dir, &server)
                .await;
        let before_blob = proj.join(".socket/blobs").join(git_sha256(&orig));
        Mock::given(method("GET"))
            .and(path(format!(
                "/v0/orgs/{ORG}/patches/blob/{}",
                git_sha256(&orig)
            )))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(orig.clone()))
            .mount(&server)
            .await;

        let step: Vec<&str> = match undo {
            "rollback" => vec!["rollback", "--yes"],
            "remove" => vec!["remove", purl.as_str(), "--yes"],
            _ => vec!["vendor", "--revert"],
        };
        let online = ["--api-url", &uri, "--org", ORG, "--api-token", "fake"];
        let still_vendored = |when: &str| {
            assert!(vendor_ledger_claims(&proj, &purl), "{tag}: {when}: ledger");
            assert!(
                read(&proj, "Cargo.toml").contains("[patch.crates-io]"),
                "{tag}: {when}: the wiring stays"
            );
            assert_eq!(
                std::fs::read(&lib).unwrap(),
                patched,
                "{tag}: {when}: the cache copy is untouched"
            );
        };
        if blobs_kept {
            // The preview names the restore and writes nothing.
            let (code, stdout, stderr) =
                run_socket(&proj, &[&step[..], &["--dry-run"]].concat(), &cargo_home);
            assert_eq!(code, 0, "{tag}: dry run failed: {stdout}\n{stderr}");
            assert!(
                stdout.contains("Would restore the original file of")
                    && stdout.contains("cargo's registry cache"),
                "{tag}: the dry run says what it would restore: {stdout}\n{stderr}"
            );
            still_vendored("after a dry run");
            // The blobs are on disk: no network.
            let (code, stdout, stderr) =
                run_socket(&proj, &[&step[..], &["--offline"]].concat(), &cargo_home);
            assert_eq!(code, 0, "{tag}: undo failed: {stdout}\n{stderr}");
            assert!(
                stdout.contains("Restored the original file of"),
                "{tag}: the run says what it restored: {stdout}\n{stderr}"
            );
            // `rollback` sweeps the blobs no record names. The restore
            // itself deletes only what it downloaded.
            assert_eq!(
                before_blob.exists(),
                undo != "rollback",
                "{tag}: a blob that was on disk is not the restore's to delete"
            );
        } else {
            std::fs::remove_dir_all(proj.join(".socket/blobs")).unwrap();
            // The preview fails where the run would.
            let (code, stdout, stderr) = run_socket(
                &proj,
                &[&step[..], &["--offline", "--dry-run"]].concat(),
                &cargo_home,
            );
            assert_ne!(code, 0, "{tag}: offline dry run: {stdout}\n{stderr}");
            still_vendored("after an offline dry run");
            let (code, stdout, stderr) =
                run_socket(&proj, &[&step[..], &["--offline"]].concat(), &cargo_home);
            assert_ne!(code, 0, "{tag}: offline undo must fail: {stdout}\n{stderr}");
            assert!(
                format!("{stdout}{stderr}").contains("still carries the patch"),
                "{tag}: the failure names the patched copy: {stdout}\n{stderr}"
            );
            still_vendored("after an offline undo");
            let (code, stdout, stderr) =
                run_socket(&proj, &[&step[..], &online[..]].concat(), &cargo_home);
            assert_eq!(code, 0, "{tag}: online undo failed: {stdout}\n{stderr}");
            assert!(
                !proj.join(".socket/blobs").exists(),
                "{tag}: the downloaded blob leaves with the entry"
            );
        }
        assert_eq!(
            std::fs::read(&lib).unwrap(),
            orig,
            "{tag}: the shared cache copy is the upstream source again"
        );
        assert!(!vendor_ledger_claims(&proj, &purl), "{tag}: unvendored");
        assert!(
            !read(&proj, ".socket/manifest.json").contains(&purl),
            "{tag}: the undo writes no manifest record"
        );

        // Another project on the machine that locks the same crate: it
        // compiles the cache copy, where the patch's marker is gone.
        let sibling = tmp.path().join("sibling");
        std::fs::create_dir_all(sibling.join("src")).unwrap();
        std::fs::write(
            sibling.join("Cargo.toml"),
            format!(
                "[package]\nname = \"sibling\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                 [dependencies]\n{DEP} = \"={version}\"\n"
            ),
        )
        .unwrap();
        std::fs::write(
            sibling.join("src/main.rs"),
            "fn main() { println!(\"{}\", cfg_if::socket_patched()); }\n",
        )
        .unwrap();
        let build = cargo(&sibling, &["build", "-q", "--offline"], &cargo_home);
        let stderr = String::from_utf8_lossy(&build.stderr);
        assert!(
            !build.status.success() && stderr.contains("socket_patched"),
            "{tag}: a sibling project must not link the patch's marker: {stderr}"
        );
    }
}

/// A same-UUID takeover moves the only record into the ledger. A later
/// scan must restore that record's bytes before replacing its UUID.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_upgrade_restores_the_agent_copy_from_the_detached_ledger() {
    const NEXT: &str = "923a6925-ec1d-4a1b-8c2d-0123456789ab";
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let server = MockServer::start().await;
    let (orig, patched) =
        agent_then_vendored_takeover(&tmp, &proj, &home, &version, &crate_dir, &server).await;
    let lib = crate_dir.join("src/lib.rs");
    let before = proj.join(".socket/blobs").join(git_sha256(&orig));
    std::fs::remove_file(&before).unwrap();
    let next: Vec<u8> = [orig.as_slice(), b"\n// newer patch\n"].concat();
    let bytes = build_patched_crate(&tmp.path().join("next"), &crate_dir, &version, &next);
    let replacement = MockServer::start().await;
    mount_patch_mocks(&replacement, NEXT, &purl, &version, &bytes, &orig, &next).await;
    let scan = |service: &MockServer, flag: &str| {
        let uri = service.uri();
        run_socket(
            &proj,
            &[
                "scan",
                "--mode",
                "vendored",
                "--yes",
                flag,
                "--api-url",
                &uri,
                "--org",
                ORG,
                "--api-token",
                "fake",
                "--patch-server-url",
                &uri,
            ],
            &home,
        )
    };
    let ledger = ".socket/vendor/state.json";
    let saved = read(&proj, ledger);
    let lock = read(&proj, "Cargo.lock");
    let manifest = read(&proj, "Cargo.toml");
    // A missing original must not turn an unserved upgrade into a
    // failure, nor an available one change the cache on a benign skip.
    for (status, code) in [
        ("pending_build", "vendor_prebuilt_pending"),
        ("build_failed", "vendor_prebuilt_unavailable"),
    ] {
        let unserved = MockServer::start().await;
        mount_patch_mocks(&unserved, NEXT, &purl, &version, &bytes, &orig, &next).await;
        Mock::given(method("POST"))
            .and(path_regex(r"/(patch|patches)/package$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"results": {(NEXT): {"status":status}}})),
            )
            .with_priority(1)
            .mount(&unserved)
            .await;
        let (exit, stdout, stderr) = scan(&unserved, "--json");
        assert_eq!(exit, 0, "{stdout}{stderr}");
        assert!(
            stdout.contains(code) && !stdout.contains("cargo_cache_"),
            "{status}: {stdout}"
        );
        assert_eq!(read(&proj, ledger), saved);
        assert_eq!(read(&proj, "Cargo.lock"), lock);
        assert_eq!(read(&proj, "Cargo.toml"), manifest);
        assert_eq!(std::fs::read(&lib).unwrap(), patched);
        std::fs::write(&before, &orig).unwrap();
    }
    std::fs::remove_file(&before).unwrap();
    let (code, stdout, stderr) = scan(&replacement, "--silent");
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(
        stderr.contains("still carries the patch"),
        "{stdout}{stderr}"
    );
    let (code, stdout, stderr) = scan(&replacement, "--json");
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("cargo_cache_restore_failed"), "{stdout}");
    assert!(!proj.join(".socket/vendor/cargo").join(NEXT).exists());
    assert_eq!(read(&proj, ledger), saved);
    assert_eq!(read(&proj, "Cargo.lock"), lock);
    assert_eq!(read(&proj, "Cargo.toml"), manifest);
    assert_eq!(std::fs::read(&lib).unwrap(), patched);

    std::fs::write(before, &orig).unwrap();
    let path = proj.join(".socket/manifest.json");
    let original_manifest = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"{invalid").unwrap();
    let (code, stdout, stderr) = scan(&replacement, "--json");
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("cargo_cache_restore_failed"), "{stdout}");
    assert_eq!(std::fs::read(&path).unwrap(), b"{invalid");
    assert_eq!(read(&proj, ledger), saved);
    assert_eq!(std::fs::read(&lib).unwrap(), patched);
    std::fs::write(path, original_manifest).unwrap();
    let (code, stdout, stderr) = scan(&replacement, "--json");
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("cargo_cache_copy_restored"), "{stdout}");
    let state: serde_json::Value = serde_json::from_str(&read(&proj, ledger)).unwrap();
    assert_eq!(state["entries"][&purl]["uuid"], NEXT);
    assert_eq!(std::fs::read(&lib).unwrap(), orig);
    assert!(!read(&proj, ".socket/manifest.json").contains(&purl));
}

/// A standalone vendor can replace a detached ledger record too.
#[tokio::test(flavor = "multi_thread")]
async fn standalone_vendor_restores_a_superseded_detached_cargo_copy() {
    const NEXT: &str = "923a6925-ec1d-4a1b-8c2d-0123456789ab";
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let server = MockServer::start().await;
    let (orig, _) =
        agent_then_vendored_takeover(&tmp, &proj, &home, &version, &crate_dir, &server).await;
    let next: Vec<u8> = [orig.as_slice(), b"\n// newer patch\n"].concat();
    stage_patch(&proj, &purl, &orig, &next);
    let manifest = ".socket/manifest.json";
    std::fs::write(
        proj.join(manifest),
        read(&proj, manifest).replace(UUID_V, NEXT),
    )
    .unwrap();
    let bytes = build_patched_crate(&tmp.path().join("next"), &crate_dir, &version, &next);
    let replacement = MockServer::start().await;
    mount_patch_mocks(&replacement, NEXT, &purl, &version, &bytes, &orig, &next).await;
    let uri = replacement.uri();
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--api-url",
            &uri,
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            &uri,
        ],
        &home,
    );
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("cargo_cache_copy_restored"), "{stdout}");
    assert!(read(&proj, ".socket/vendor/state.json").contains(NEXT));
    assert!(read(&proj, manifest).contains(NEXT));
    assert_eq!(std::fs::read(crate_dir.join("src/lib.rs")).unwrap(), orig);
}

#[tokio::test(flavor = "multi_thread")]
async fn vendored_undo_preserves_the_files_of_an_overlapping_agent_patch() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let server = MockServer::start().await;
    let (orig, patched) =
        agent_then_vendored_takeover(&tmp, &proj, &home, &version, &crate_dir, &server).await;
    stage_patch(&proj, &purl, &orig, &patched);
    let path = proj.join(".socket/manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let other = b"// agent-only file\n";
    std::fs::write(crate_dir.join("src/extra.rs"), other).unwrap();
    let owner = &mut manifest["patches"][&purl];
    owner["uuid"] = serde_json::json!(UUID_H);
    owner["files"]["src/extra.rs"] =
        serde_json::json!({"beforeHash":"", "afterHash":git_sha256(other)});
    std::fs::write(&path, manifest.to_string()).unwrap();

    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--revert", "--json"], &home);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(!stdout.contains("cargo_cache_copy_restored"), "{stdout}");
    assert!(!vendor_ledger_claims(&proj, &purl));
    assert_eq!(
        std::fs::read(crate_dir.join("src/lib.rs")).unwrap(),
        patched
    );
    assert_eq!(
        std::fs::read(crate_dir.join("src/extra.rs")).unwrap(),
        other
    );
}

/// The undo of a vendored crate judges the cache copy by its bytes: one
/// that is already the upstream source needs no blob and is not written,
/// and `--json` carries a note only for a copy the run restored.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_undo_restores_only_a_patched_cache_copy() {
    for copy_patched in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
            return;
        };
        let purl = format!("pkg:cargo/{DEP}@{version}");
        let lib = crate_dir.join("src/lib.rs");
        let server = MockServer::start().await;
        let (orig, _) =
            agent_then_vendored_takeover(&tmp, &proj, &cargo_home, &version, &crate_dir, &server)
                .await;
        if !copy_patched {
            // Put back by hand, as cargo unpacking the crate again does.
            std::fs::write(&lib, &orig).unwrap();
            std::fs::remove_dir_all(proj.join(".socket/blobs")).unwrap();
        }
        let (code, stdout, stderr) = run_socket(
            &proj,
            &["rollback", "--yes", "--json", "--offline"],
            &cargo_home,
        );
        assert_eq!(code, 0, "rollback failed: {stdout}\n{stderr}");
        let env: serde_json::Value = serde_json::from_str(&stdout).expect("json envelope");
        let noted = stdout.contains("cargo_cache_copy_restored");
        assert_eq!(
            noted, copy_patched,
            "the restore is noted exactly when a copy was restored: {env}"
        );
        assert_eq!(std::fs::read(&lib).unwrap(), orig);
        assert!(!vendor_ledger_claims(&proj, &purl), "unvendored: {env}");
    }
}

/// What the undo does with a cache copy it cannot restore from the
/// ledger's record, by what makes it so.
///
/// * A file that holds neither the patched nor the original bytes is not
///   the record's to restore: the undo leaves it alone and goes ahead,
///   with the before-blob on disk or not.
/// * A record whose before-hash is a path, not a blob hash, restores
///   nothing and deletes nothing: the hash is ledger text, and the file it
///   names is outside `.socket/blobs`.
/// * A manifest that cannot be read leaves open whether agent mode still
///   records the patch on a patched copy: the entry stays.
/// * A lone mirror with matching bytes is ambiguous. Retain the entry
///   without writing to the mirror.
/// * Behind a registry mirror, agent mode patches the mirror's copy of the
///   crate beside any crates.io copy (#2909). A pristine crates.io copy
///   does not make that copy's patch go away: the entry stays here too,
///   with the archive cargo unpacked the mirror's copy from or without it,
///   and with the mirror's directory of the cache a link.
/// * A linked crate directory in a registry that is neither crates.io nor
///   such a mirror is none of the record's: the undo goes ahead.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_undo_of_a_cache_copy_it_cannot_restore() {
    for case in [
        "other bytes",
        "unsafe before-hash",
        "unreadable manifest",
        "mirror",
        "mirror beside crates.io",
        "mirror beside crates.io, archive gone",
        "mirror beside crates.io, linked directory",
        "linked copy elsewhere",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
            return;
        };
        let purl = format!("pkg:cargo/{DEP}@{version}");
        let mut lib = crate_dir.join("src/lib.rs");
        let server = MockServer::start().await;
        let (orig, patched) =
            agent_then_vendored_takeover(&tmp, &proj, &cargo_home, &version, &crate_dir, &server)
                .await;
        std::fs::remove_dir_all(proj.join(".socket/blobs")).unwrap();
        let sentinel = tmp.path().join("sentinel");
        std::fs::write(&sentinel, "not a blob").unwrap();
        let mut expect_copy = patched.clone();
        match case {
            "linked copy elsewhere" => {
                // The crates.io copy is as cargo unpacks it, and another
                // registry's directory holds a link under the crate's name.
                std::fs::write(&lib, &orig).unwrap();
                expect_copy = orig.clone();
                let other = cargo_home.join("registry/src/other.example-0000000000000000");
                std::fs::create_dir_all(&other).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(&crate_dir, other.join(crate_dir.file_name().unwrap()))
                    .unwrap();
                std::fs::create_dir_all(proj.join(".cargo")).unwrap();
                std::fs::write(
                    proj.join(".cargo/config.toml"),
                    "[source.crates-io]\nreplace-with = \"mirror\"\n\n[source.mirror]\n\
                     registry = \"sparse+http://127.0.0.1:9/mirror/\"\n",
                )
                .unwrap();
            }
            "mirror beside crates.io"
            | "mirror beside crates.io, archive gone"
            | "mirror beside crates.io, linked directory" => {
                // The mirror's copy, beside the archive cargo unpacked it
                // from (crates.io's own bytes), holds the patch. The
                // crates.io copy is as cargo unpacks it. In a trimmed
                // cache the mirror's copy has no archive left, and agent
                // mode behind the mirror patches it all the same.
                let registry = cargo_home.join("registry");
                let index = crate_dir.parent().unwrap().file_name().unwrap();
                let leaf = crate_dir.file_name().unwrap().to_str().unwrap();
                let mirror = "mirror.corp.example-1234567890abcdef";
                if case.ends_with("linked directory") {
                    // The mirror's directory of the cache is a link (to
                    // another volume, say): agent mode patches through it.
                    let target = tmp.path().join("mirror-directory");
                    std::fs::create_dir_all(&target).unwrap();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(&target, registry.join("src").join(mirror)).unwrap();
                    #[cfg(not(unix))]
                    continue;
                }
                let copy = registry.join("src").join(mirror).join(leaf);
                std::fs::create_dir_all(copy.join("src")).unwrap();
                for file in ["Cargo.toml", "src/lib.rs"] {
                    std::fs::copy(crate_dir.join(file), copy.join(file)).unwrap();
                }
                std::fs::write(&lib, &orig).unwrap();
                if !case.ends_with("archive gone") {
                    let archive = format!("{leaf}.crate");
                    std::fs::create_dir_all(registry.join("cache").join(mirror)).unwrap();
                    std::fs::copy(
                        registry.join("cache").join(index).join(&archive),
                        registry.join("cache").join(mirror).join(&archive),
                    )
                    .unwrap();
                }
                std::fs::create_dir_all(proj.join(".cargo")).unwrap();
                let config = proj.join(".cargo/config.toml");
                let mut text = std::fs::read_to_string(&config).unwrap_or_default();
                text.push_str(
                    "\n[source.crates-io]\nreplace-with = \"mirror\"\n\n[source.mirror]\n\
                     registry = \"sparse+http://127.0.0.1:9/mirror/\"\n",
                );
                std::fs::write(&config, text).unwrap();
                lib = copy.join("src/lib.rs");
            }
            "mirror" => {
                let mirror = cargo_home.join("registry/src/mirror-1234567890abcdef");
                std::fs::rename(crate_dir.parent().unwrap(), &mirror).unwrap();
                lib = mirror
                    .join(crate_dir.file_name().unwrap())
                    .join("src/lib.rs");
            }
            "other bytes" => {
                expect_copy = b"pub fn edited_by_hand() {}\n".to_vec();
                std::fs::write(&lib, &expect_copy).unwrap();
            }
            "unsafe before-hash" => {
                let state_path = proj.join(".socket/vendor/state.json");
                let mut state: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
                state["entries"][&purl]["record"]["files"]["src/lib.rs"]["beforeHash"] =
                    serde_json::json!(sentinel.to_str().unwrap());
                std::fs::write(&state_path, serde_json::to_string_pretty(&state).unwrap()).unwrap();
            }
            _ => std::fs::write(proj.join(".socket/manifest.json"), "{ not json").unwrap(),
        }
        let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--revert"], &cargo_home);
        let out = format!("{stdout}\n{stderr}");
        if matches!(case, "other bytes" | "linked copy elsewhere") {
            assert_eq!(code, 0, "{case}: the undo goes ahead: {out}");
            assert!(!vendor_ledger_claims(&proj, &purl), "{case}: unvendored");
            assert!(
                !out.contains("registry cache"),
                "{case}: nothing is said about a copy that is not the record's: {out}"
            );
        } else {
            assert_ne!(code, 0, "{case}: the undo must fail: {out}");
            assert!(
                vendor_ledger_claims(&proj, &purl),
                "{case}: the entry stays"
            );
            assert!(
                read(&proj, "Cargo.toml").contains("[patch.crates-io]"),
                "{case}: the wiring stays"
            );
            assert!(
                out.contains(if case.starts_with("mirror") {
                    "unverified Cargo registry"
                } else {
                    "still carries the patch"
                }),
                "{case}: the failure names the patched copy: {out}"
            );
        }
        assert_eq!(
            std::fs::read(&lib).unwrap(),
            expect_copy,
            "{case}: the copy"
        );
        assert_eq!(
            std::fs::read_to_string(&sentinel).unwrap(),
            "not a blob",
            "{case}: a file outside .socket/blobs is never the undo's to delete"
        );
    }
}

/// Patch the fixture's crate in agent mode, then take it over with
/// `scan --mode vendored` against `server`. Returns the crate's original
/// and patched `src/lib.rs`. The takeover moves the record to the ledger
/// and leaves the registry cache copy patched.
async fn agent_then_vendored_takeover(
    tmp: &tempfile::TempDir,
    proj: &Path,
    cargo_home: &Path,
    version: &str,
    crate_dir: &Path,
    server: &MockServer,
) -> (Vec<u8>, Vec<u8>) {
    let purl = format!("pkg:cargo/{DEP}@{version}");
    let lib = crate_dir.join("src/lib.rs");
    let orig = std::fs::read(&lib).unwrap();
    let patched: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();

    // Agent mode: the record, both blobs, and the cache copy patched.
    stage_patch(proj, &purl, &orig, &patched);
    std::fs::write(proj.join(".socket/blobs").join(git_sha256(&orig)), &orig).unwrap();
    let (code, stdout, stderr) = run_socket(proj, &["apply", "--offline"], cargo_home);
    assert_eq!(code, 0, "apply failed: {stdout}\n{stderr}");
    assert_eq!(std::fs::read(&lib).unwrap(), patched, "applied");

    // The vendored takeover of the same patch.
    let crate_bytes = build_patched_crate(&tmp.path().join("stage"), crate_dir, version, &patched);
    mount_patch_mocks(
        server,
        UUID_V,
        &purl,
        version,
        &crate_bytes,
        &orig,
        &patched,
    )
    .await;
    let uri = server.uri();
    let (code, stdout, stderr) = run_socket(
        proj,
        &[
            "scan",
            "--mode",
            "vendored",
            "--json",
            "--yes",
            "--api-url",
            &uri,
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            &uri,
        ],
        cargo_home,
    );
    assert_eq!(code, 0, "vendored scan failed: {stdout}\n{stderr}");
    assert!(vendor_ledger_claims(proj, &purl), "vendored");
    assert!(
        stdout.contains("vendor_manifest_record_migrated"),
        "the record moves to the ledger: {stdout}"
    );
    assert!(
        !read(proj, ".socket/manifest.json").contains(&purl),
        "vendored mode is manifest-free"
    );
    assert_eq!(
        std::fs::read(&lib).unwrap(),
        patched,
        "vendoring leaves the cache copy as it was"
    );
    (orig, patched)
}

// ── #2884: a hosted pin of a newer patch over an agent-mode record ──────────
// Agent mode patches the crate in cargo's shared registry cache. A hosted pin
// of another patch of the release unpacks under its own registry directory,
// so no install replaces that copy and the manifest record is the only way
// to restore it. The hosted run keeps the record while a cache copy still
// holds its patch, and only reads the cache: `rollback` restores the copy.

/// The fixture of the tests below: patch A (`UUID_V`) recorded in agent
/// mode, and `server` offering patch B (`UUID_H`) of the same release to a
/// hosted run.
struct SupersededAgentPatch {
    purl: String,
    /// The patched file in the registry cache copy.
    lib: PathBuf,
    orig: Vec<u8>,
    patched_a: Vec<u8>,
    patched_b: Vec<u8>,
    /// The crates.io index mirror an undo of the pin reads.
    index: String,
    /// The flags of an online run against `server`.
    online: Vec<String>,
}

impl SupersededAgentPatch {
    async fn stage(
        tmp: &tempfile::TempDir,
        proj: &Path,
        cargo_home: &Path,
        version: &str,
        crate_dir: &Path,
        server: &MockServer,
        staged: Staged,
    ) -> Self {
        let purl = format!("pkg:cargo/{DEP}@{version}");
        let lib = crate_dir.join("src/lib.rs");
        let orig = std::fs::read(&lib).unwrap();
        let patched_a: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
        let patched_b: Vec<u8> = if staged.same_bytes {
            patched_a.clone()
        } else {
            [
                orig.as_slice(),
                b"\n/// Patch B marker.\npub fn socket_patched_b() -> u32 { 2 }\n".as_slice(),
            ]
            .concat()
        };

        stage_patch(proj, &purl, &orig, &patched_a);
        std::fs::write(proj.join(".socket/blobs").join(git_sha256(&orig)), &orig).unwrap();
        if staged.applied {
            let (code, stdout, stderr) = run_socket(proj, &["apply", "--offline"], cargo_home);
            assert_eq!(code, 0, "apply failed: {stdout}\n{stderr}");
            assert_eq!(std::fs::read(&lib).unwrap(), patched_a, "applied");
        }

        let lock_pristine = std::fs::read(proj.join("Cargo.lock")).unwrap();
        let index =
            mount_crates_index(server, version, &String::from_utf8_lossy(&lock_pristine)).await;
        let crate_bytes =
            build_patched_crate(&tmp.path().join("stage"), crate_dir, version, &patched_b);
        mount_hosted_mocks(server, &purl, version, &crate_bytes, &orig, &patched_b).await;
        let uri = server.uri();
        let online = [
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ]
        .map(String::from)
        .to_vec();
        Self {
            purl,
            lib,
            orig,
            patched_a,
            patched_b,
            index,
            online,
        }
    }

    /// Run `args` online against the fixture's server; the envelope.
    fn run(
        &self,
        proj: &Path,
        cargo_home: &Path,
        args: &[&str],
    ) -> (i32, serde_json::Value, String) {
        let args: Vec<&str> = args
            .iter()
            .copied()
            .chain(self.online.iter().map(String::as_str))
            .collect();
        let (code, stdout, stderr) = run_socket_env(
            proj,
            &args,
            cargo_home,
            &[("SOCKET_CRATES_INDEX", self.index.as_str())],
        );
        let envelope: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("{args:?}: no json envelope ({e}): {stdout}\n{stderr}"));
        (code, envelope, stdout)
    }

    fn recorded(&self, proj: &Path) -> bool {
        read(proj, ".socket/manifest.json").contains(UUID_V)
    }
}

/// How [`SupersededAgentPatch::stage`] leaves the fixture.
#[derive(Clone, Copy)]
struct Staged {
    /// Patch A is applied to the registry cache copy, not only recorded.
    applied: bool,
    /// Patch B changes the file to the bytes patch A does (a patch
    /// republished under a new id), so the pinned crate's own copy holds
    /// the bytes of record A.
    same_bytes: bool,
}

const APPLIED: Staged = Staged {
    applied: true,
    same_bytes: false,
};

/// The details of the run warnings of `code`.
fn warning_details<'a>(envelope: &'a serde_json::Value, code: &str) -> Vec<&'a str> {
    envelope["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["code"] == code)
        .filter_map(|w| w["detail"].as_str())
        .collect()
}

/// `scan` and `get --mode hosted` keep the record of patch A while the
/// registry cache copy still holds it, say so, and leave that copy as it
/// is; the dry run says the same and writes nothing. A build then unpacks
/// the pinned crate beside that copy. The undo the warning names restores
/// the copy and removes the record, and the next run pins again with
/// nothing left to keep.
///
/// The third round pins a patch that changes the file to the bytes patch
/// A does: the pinned crate's copy then holds the record's bytes, and is
/// still not the copy the undo writes.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_pin_of_a_newer_patch_keeps_the_record_of_a_patched_cache_copy() {
    for (entry, same_bytes) in [("scan", false), ("get", false), ("scan", true)] {
        let tag = format!("{entry}, same_bytes={same_bytes}");
        let tmp = tempfile::tempdir().unwrap();
        let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
            return;
        };
        let server = MockServer::start().await;
        let fx = SupersededAgentPatch::stage(
            &tmp,
            &proj,
            &cargo_home,
            &version,
            &crate_dir,
            &server,
            Staged {
                same_bytes,
                ..APPLIED
            },
        )
        .await;
        let pin: Vec<&str> = match entry {
            "scan" => vec!["scan", "--mode", "hosted", "--json", "--yes"],
            _ => vec!["get", &fx.purl, "--mode", "hosted", "--json", "--yes"],
        };
        let undo = format!("`socket-patch rollback {}", fx.purl);

        // The run and a preview over the pin it left: the record stays,
        // the copy is not written.
        for dry_run in [false, true] {
            let before = project_snapshot(&proj);
            let args: Vec<&str> = pin
                .iter()
                .copied()
                .chain(dry_run.then_some("--dry-run"))
                .collect();
            let (code, envelope, stdout) = fx.run(&proj, &cargo_home, &args);
            assert_eq!(code, 0, "{tag}, dry_run={dry_run}: {stdout}");
            assert_eq!(
                hosted_pinned(&envelope),
                1,
                "{tag}, dry_run={dry_run}: {stdout}"
            );
            assert!(
                fx.recorded(&proj),
                "{tag}, dry_run={dry_run}: the record stays: {stdout}"
            );
            assert_eq!(
                std::fs::read(&fx.lib).unwrap(),
                fx.patched_a,
                "{tag}, dry_run={dry_run}: the cache copy is not written"
            );
            let kept = warning_details(&envelope, "cargo_cache_patch_kept");
            assert_eq!(kept.len(), 1, "{tag}, dry_run={dry_run}: {stdout}");
            assert!(
                kept[0].starts_with(&format!("{}: its record ", fx.purl))
                    && kept[0].contains(if dry_run { "would be left" } else { "was left" })
                    && kept[0].contains("cargo's registry cache")
                    && kept[0].contains("still holds the recorded patch")
                    && kept[0].contains(&undo),
                "{tag}, dry_run={dry_run}: the warning names the copy and the undo: {stdout}"
            );
            assert!(
                warning_details(&envelope, "hosted_manifest_record_dropped").is_empty(),
                "{tag}, dry_run={dry_run}: nothing is reported as removed: {stdout}"
            );
            if dry_run {
                assert_eq!(
                    project_snapshot(&proj),
                    before,
                    "{tag}: a dry run writes nothing in the project"
                );
            }
        }

        // The pinned crate installs beside the copy agent mode patched: no
        // install replaces that copy.
        assert_build_ok(
            &format!("{tag}: build on the pin"),
            &cargo(&proj, &["build", "--locked"], &cargo_home),
        );
        let leaf = format!("{DEP}-{version}");
        let pinned_lib = std::fs::read_dir(cargo_home.join("registry/src"))
            .unwrap()
            .flatten()
            .map(|index| index.path().join(&leaf).join("src/lib.rs"))
            .find(|lib| lib.is_file() && *lib != fx.lib)
            .expect("the pinned crate unpacks under its own registry directory");
        assert_eq!(
            std::fs::read(&pinned_lib).unwrap(),
            fx.patched_b,
            "{tag}: the pinned crate's copy"
        );
        assert_eq!(
            std::fs::read(&fx.lib).unwrap(),
            fx.patched_a,
            "{tag}: the build leaves the copy agent mode patched as it was"
        );

        // The undo the warning names: the copy is original, the record
        // gone, and the pinned crate's copy is not the one written.
        let (code, _, stdout) = fx.run(
            &proj,
            &cargo_home,
            &["rollback", &fx.purl, "--yes", "--json"],
        );
        assert_eq!(code, 0, "{tag}: rollback: {stdout}");
        assert_eq!(
            std::fs::read(&fx.lib).unwrap(),
            fx.orig,
            "{tag}: the cache copy is original after the undo: {stdout}"
        );
        assert_eq!(
            std::fs::read(&pinned_lib).unwrap(),
            fx.patched_b,
            "{tag}: the undo leaves the pinned crate's copy: {stdout}"
        );
        assert!(!fx.recorded(&proj), "{tag}: the record is gone: {stdout}");

        // The run again: the pin is back and nothing is kept.
        let (code, envelope, stdout) = fx.run(&proj, &cargo_home, &pin);
        assert_eq!(code, 0, "{tag}: again: {stdout}");
        assert_eq!(hosted_pinned(&envelope), 1, "{tag}: again: {stdout}");
        assert!(
            warning_details(&envelope, "cargo_cache_patch_kept").is_empty(),
            "{tag}: again: {stdout}"
        );
        assert_eq!(
            std::fs::read(&fx.lib).unwrap(),
            fx.orig,
            "{tag}: again: the cache copy stays original"
        );
    }
}

/// Control: a record whose patch is on no copy (it was never applied here)
/// goes as before, with no other warning.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_pin_drops_the_record_of_an_unpatched_cache_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let server = MockServer::start().await;
    let fx = SupersededAgentPatch::stage(
        &tmp,
        &proj,
        &cargo_home,
        &version,
        &crate_dir,
        &server,
        Staged {
            applied: false,
            ..APPLIED
        },
    )
    .await;
    let (code, envelope, stdout) = fx.run(
        &proj,
        &cargo_home,
        &["scan", "--mode", "hosted", "--json", "--yes"],
    );
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(hosted_pinned(&envelope), 1, "{stdout}");
    assert!(!fx.recorded(&proj), "the record is gone: {stdout}");
    assert_eq!(std::fs::read(&fx.lib).unwrap(), fx.orig, "untouched");
    let dropped = warning_details(&envelope, "hosted_manifest_record_dropped");
    assert_eq!(dropped.len(), 1, "{stdout}");
    assert_eq!(
        envelope["warnings"].as_array().map(Vec::len),
        Some(1),
        "no other warning: {stdout}"
    );
}

/// The pinned crate's own copy is not taken for the record's, even when
/// it is the only copy of the release in the cache and holds the very
/// bytes the record names: a checkout built on a pin whose patch was
/// republished under a new id (or pinned before under the record's own),
/// with a manifest that still records the old one.
///
/// - The project resolves crates.io from crates.io: agent mode patched a
///   crates.io copy, there is none, so no copy holds the record's patch
///   and the record goes.
/// - The project's cargo config resolves crates.io from another registry:
///   a copy there may be one agent mode patched, and nothing tells it from
///   the pinned crate's. The record stays, and the warning says where the
///   bytes are.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_pin_does_not_take_the_pinned_crates_copy_for_the_records() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
        return;
    };
    let server = MockServer::start().await;
    let fx = SupersededAgentPatch::stage(
        &tmp,
        &proj,
        &cargo_home,
        &version,
        &crate_dir,
        &server,
        Staged {
            applied: false,
            same_bytes: true,
        },
    )
    .await;
    let scan = ["scan", "--mode", "hosted", "--json", "--yes"];

    // A project pinned and built with no agent record, on a machine whose
    // cache holds the pinned crate alone.
    let manifest = proj.join(".socket/manifest.json");
    let recorded = std::fs::read(&manifest).unwrap();
    std::fs::remove_file(&manifest).unwrap();
    let (code, envelope, stdout) = fx.run(&proj, &cargo_home, &scan);
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(hosted_pinned(&envelope), 1, "{stdout}");
    assert_build_ok(
        "build on the pin",
        &cargo(&proj, &["build", "--locked"], &cargo_home),
    );
    std::fs::remove_dir_all(&crate_dir).unwrap();
    let leaf = format!("{DEP}-{version}");
    let pinned_lib = std::fs::read_dir(cargo_home.join("registry/src"))
        .unwrap()
        .flatten()
        .map(|index| index.path().join(&leaf).join("src/lib.rs"))
        .find(|lib| lib.is_file())
        .expect("the pinned crate is unpacked");
    assert_eq!(std::fs::read(&pinned_lib).unwrap(), fx.patched_b, "pinned");

    // The manifest still records patch A, whose file is byte for byte the
    // pinned patch's.
    std::fs::write(&manifest, &recorded).unwrap();
    let config = proj.join(".cargo/config.toml");
    let pinned_config = std::fs::read_to_string(&config).unwrap();
    let source = "\n[source.crates-io]\nreplace-with = \"mirror\"\n\n[source.mirror]\n\
                  registry = \"sparse+http://127.0.0.1:9/mirror/\"\n";
    for mirrored in [true, false] {
        let text = if mirrored {
            format!("{pinned_config}{source}")
        } else {
            pinned_config.clone()
        };
        std::fs::write(&config, text).unwrap();
        for dry_run in [true, false] {
            let tag = format!("mirrored={mirrored}, dry_run={dry_run}");
            let args: Vec<&str> = scan
                .iter()
                .copied()
                .chain(dry_run.then_some("--dry-run"))
                .collect();
            let (code, envelope, stdout) = fx.run(&proj, &cargo_home, &args);
            assert_eq!(code, 0, "{tag}: {stdout}");
            assert_eq!(
                std::fs::read(&pinned_lib).unwrap(),
                fx.patched_b,
                "{tag}: the pinned crate's copy keeps its patch: {stdout}"
            );
            let kept = warning_details(&envelope, "cargo_cache_patch_kept");
            let dropped = warning_details(&envelope, "hosted_manifest_record_dropped");
            if mirrored {
                assert!(fx.recorded(&proj), "{tag}: the record stays: {stdout}");
                assert!(
                    kept.len() == 1
                        && kept[0].starts_with(&format!("{}: its record ", fx.purl))
                        && kept[0].contains("cannot identify the registry")
                        && !kept[0].contains("socket-patch rollback"),
                    "{tag}: the warning says why, and promises no undo: {stdout}"
                );
                assert!(dropped.is_empty(), "{tag}: {stdout}");
            } else {
                assert_eq!(
                    fx.recorded(&proj),
                    dry_run,
                    "{tag}: the record goes on the run: {stdout}"
                );
                assert!(kept.is_empty(), "{tag}: {stdout}");
                assert_eq!(dropped.len(), 1, "{tag}: {stdout}");
            }
        }
    }

    // Behind a mirror, a copy that cannot be judged is no proof that the
    // patch is gone: with a link where the crate's directory was, the
    // record stays.
    #[cfg(unix)]
    {
        std::fs::write(&manifest, &recorded).unwrap();
        std::fs::write(&config, format!("{pinned_config}{source}")).unwrap();
        let pinned_dir = pinned_lib.parent().unwrap().parent().unwrap();
        let moved = tmp.path().join("moved-crate");
        std::fs::rename(pinned_dir, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, pinned_dir).unwrap();
        let (code, envelope, stdout) = fx.run(&proj, &cargo_home, &scan);
        assert_eq!(code, 0, "linked copy: {stdout}");
        assert!(
            fx.recorded(&proj),
            "linked copy: the record stays: {stdout}"
        );
        let kept = warning_details(&envelope, "cargo_cache_patch_kept");
        assert!(
            kept.len() == 1 && kept[0].contains("linked crate"),
            "linked copy: the warning says what could not be checked: {stdout}"
        );
        assert!(
            warning_details(&envelope, "hosted_manifest_record_dropped").is_empty(),
            "linked copy: {stdout}"
        );
    }
}
