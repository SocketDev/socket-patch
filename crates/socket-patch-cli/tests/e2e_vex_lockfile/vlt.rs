//! Hermetic manifest-less VEX cells for vlt — every `vlt-lock.json` grammar
//! era, no vlt binary, all three OSes, never `#[ignore]`d.
//!
//! The real-vlt halves live in `e2e_redirect_vlt_build.rs` (hosted) and
//! `e2e_vendor_vlt_build.rs` (vendored), which end in
//! [`run_vlt_vex_matrix`]. This suite covers the evidence edges a real
//! install cannot stage, over the eras the hosted rewriter writes
//! (`lockfileVersion: 1` tilde ids, `0` legacy `·npm·` ids, and the
//! version-less `··` ids):
//!
//! * hosted — the REAL `scan --mode hosted` (a wiremock patch API whose
//!   granted artifact URL is on the mock origin, so `vex` gets it as
//!   `--patch-server-url`) rewrites the
//!   lock over an importer copy; then vlt's installed state is staged (the
//!   importer copy and `node_modules/.vlt/<DepID>/node_modules/left-pad`)
//!   and, with the manifest deleted:
//!   - the scan wrote no ledger (v5), so offline there is no local record
//!     (`record_unavailable`, zero requests);
//!   - installed + patched attests `(redirected)` from the patch API's
//!     record;
//!   - a tampered or pristine store copy is omitted (`hash_mismatch` /
//!     `not_applied`) even though the importer copy is patched;
//!   - not installed attests from the lock's sha512 pin, except in the
//!     version-less lock vlt ≥ rc.15 re-resolves (`package_not_found`,
//!     `patched_ref_unattributable`);
//!   - a record naming another package, or another patch, is omitted
//!     (`record_mismatch`);
//!   - `--offline` is omitted (`record_unavailable`) with zero requests;
//!   - the same URL off the configured origin, on a look-alike host, or with
//!     an uppercase patch uuid is not a reference to that patch;
//!   - a BOM-prefixed lock (vlt cannot read it) references nothing.
//! * a same-`name@version` instance a named alias still resolves from its
//!   registry keeps the hosted ref off the lockfile basis: only an installed
//!   tree whose every copy verifies attests.
//!
//! * vendored — the REAL `vendor --offline` wires the `lockfileVersion` 1
//!   and 0 locks to the committed directory artifact; with the manifest,
//!   the ledgers and `node_modules` deleted:
//!   - the committed dir attests `(vendored)` from the lock + patch API;
//!   - a record naming another package is omitted (`record_mismatch`);
//!   - `--offline` is omitted (`record_unavailable`);
//!   - a tampered committed member is omitted (`vendor_hash_mismatch`);
//!   - the wiring reverted with the ledger and artifact left behind is
//!     `vendor_unwired`, also under `--no-verify`;
//!
//!   The shared matrix also runs over a vendored checkout.

#[path = "../prebuilt_common/mod.rs"]
mod prebuilt_common;

use std::path::{Path, PathBuf};

use wiremock::MockServer;

#[path = "../vlt_hosted_common/mod.rs"]
mod hosted;
#[path = "../vex_e2e_common/vlt.rs"]
mod vlt_vex;

use hosted::{Era, NAME, PATCHED, PRISTINE, PURL, UUID, VERSION};
use vlt_vex::{
    assert_absent, assert_attested, assert_not_attested, binary, git_sha256, patch_view, run_vex,
    run_vlt_vex_matrix, strip_ledgers, strip_manifest, Marker, PatchApi, VexRun, VltMode,
    VltVexCase, VLT_LOCK,
};

const VULNS: &[(&str, &[&str])] = &[(hosted::GHSA, &["CVE-2026-4242"])];
const TAMPERED: &[u8] = b"module.exports = 'not the patch'\n";
const ERAS: &[(Era, &str)] = &[(Era::V1, "v1"), (Era::V0, "v0"), (Era::A0, "a0")];

/// The view the API serves: real before/after hashes of `index.js`, so a
/// pristine install reads `not_applied` and a foreign one `hash_mismatch`.
fn view(uuid: &str, purl: &str) -> serde_json::Value {
    let mut v = patch_view(
        uuid,
        purl,
        &[("package/index.js", &git_sha256(PATCHED))],
        VULNS,
    );
    v["files"]["package/index.js"]["beforeHash"] = serde_json::Value::String(git_sha256(PRISTINE));
    v
}

fn api_with(uuid: &str, purl: &str) -> PatchApi {
    PatchApi::start(vec![(UUID.to_string(), view(uuid, purl))])
}

/// vlt's installed state for `id`: the importer copy and its store entry,
/// both holding `index`.
fn install(root: &Path, id: &str, index: &[u8]) {
    let _ = std::fs::remove_dir_all(root.join("node_modules"));
    hosted::install_importer(root, index);
    hosted::install_store(root, id, index);
}

struct HostedProject {
    root: PathBuf,
    /// The mock origin the lock's hosted URL is on.
    origin: String,
    /// The lock `scan --mode hosted` wrote.
    lock: String,
    /// The lock before the scan.
    registry_lock: String,
}

/// `scan --mode hosted` over a registry lock of `era` with a pristine
/// importer copy (nothing in vlt's store, so the heal has nothing to do).
fn hosted_project(tmp: &Path, era: Era, tag: &str) -> HostedProject {
    let root = tmp.join(format!("hosted-{tag}"));
    std::fs::create_dir_all(&root).unwrap();
    hosted::write_vlt_project(&root, era);
    let registry_lock = hosted::read(&root, VLT_LOCK);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = rt.block_on(MockServer::start());
    rt.block_on(hosted::mock_all(&server));
    let (code, doc) = hosted::scan_hosted(&root, &server, &[], &[]);
    assert_eq!(code, 0, "[{tag}] scan: {doc:#}");
    assert_eq!(hosted::redirected(&doc), 1, "[{tag}] scan: {doc:#}");
    let lock = hosted::read(&root, VLT_LOCK);
    let url = hosted::artifact_url(&server);
    let pin = hosted::sha512_sri(&hosted::patched_tarball());
    assert!(
        lock.contains(&url) && lock.contains(&pin),
        "[{tag}] the lock must pin the hosted tarball:\n{lock}"
    );
    assert!(!root.join(".socket/manifest.json").exists());
    vlt_vex::assert_no_hosted_ledger(&root, &format!("[{tag}]"));
    HostedProject {
        root,
        origin: server.uri(),
        lock,
        registry_lock,
    }
}

#[test]
fn hosted_every_vlt_era_manifestless_evidence_cells() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = binary();
    for (era, tag) in ERAS {
        let p = hosted_project(tmp.path(), *era, tag);
        let root = &p.root;
        let id = era.dep_id();
        let online = |api: &PatchApi| VexRun {
            patch_server_url: Some(p.origin.clone()),
            ..VexRun::online(api)
        };
        install(root, id, PATCHED);

        let silent = PatchApi::empty();
        let out = run_vex(
            &bin,
            root,
            &VexRun {
                patch_server_url: Some(p.origin.clone()),
                proxy_url: Some(silent.uri()),
                ..VexRun::offline()
            },
        );
        assert_eq!(out.code, Some(1), "[{tag}] no local record, offline: {out}");
        assert_not_attested(&out.envelope, PURL, "record_unavailable");
        silent.assert_no_requests();

        let api = api_with(UUID, PURL);
        let out = run_vex(&bin, root, &online(&api));
        assert_eq!(out.code, Some(0), "[{tag}] patched: {out}");
        assert_attested(out.doc(), PURL, UUID, Marker::Redirected, VULNS);
        assert!(api.view_requests(UUID) >= 1, "[{tag}]");

        for (index, reason) in [(TAMPERED, "hash_mismatch"), (PRISTINE, "not_applied")] {
            hosted::install_store(root, id, index);
            let out = run_vex(&bin, root, &online(&api));
            assert_eq!(out.code, Some(1), "[{tag}] store {reason}: {out}");
            assert_not_attested(&out.envelope, PURL, reason);
            assert_absent(out.doc.as_ref(), PURL);
        }

        std::fs::remove_dir_all(root.join("node_modules")).unwrap();
        let out = run_vex(&bin, root, &online(&api));
        if *era == Era::A0 {
            // vlt ≥ rc.15 re-resolves a version-less lock, so its pin is no
            // evidence of what installs (as in-run `--vex` withholds it).
            assert_eq!(out.code, Some(1), "[{tag}] not installed: {out}");
            assert_not_attested(&out.envelope, PURL, "package_not_found");
            assert_absent(out.doc.as_ref(), PURL);
            assert!(
                out.envelope
                    .to_string()
                    .contains("patched_ref_unattributable"),
                "[{tag}] the withheld pin is diagnosed: {out}"
            );
        } else {
            assert_eq!(out.code, Some(0), "[{tag}] not installed: {out}");
            assert_attested(out.doc(), PURL, UUID, Marker::Redirected, VULNS);
        }
        install(root, id, PATCHED);

        for (what, uuid, purl) in [
            ("another purl", UUID, "pkg:npm/right-pad@1.3.0"),
            ("another uuid", "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f", PURL),
        ] {
            let api = api_with(uuid, purl);
            let out = run_vex(&bin, root, &online(&api));
            assert_eq!(out.code, Some(1), "[{tag}] record names {what}: {out}");
            assert_not_attested(&out.envelope, PURL, "record_mismatch");
            assert_absent(out.doc.as_ref(), PURL);
        }

        let silent = PatchApi::empty();
        let out = run_vex(
            &bin,
            root,
            &VexRun {
                patch_server_url: Some(p.origin.clone()),
                proxy_url: Some(silent.uri()),
                ..VexRun::offline()
            },
        );
        assert_eq!(out.code, Some(1), "[{tag}] offline: {out}");
        assert_not_attested(&out.envelope, PURL, "record_unavailable");
        silent.assert_no_requests();

        let api = api_with(UUID, PURL);
        let out = run_vex(&bin, root, &VexRun::online(&api));
        assert_eq!(out.code, Some(2), "[{tag}] origin not configured: {out}");
        assert_eq!(out.envelope["error"]["code"], "manifest_not_found", "{out}");
        api.assert_no_requests();

        let (host, port) = p
            .origin
            .trim_start_matches("http://")
            .rsplit_once(':')
            .unwrap();
        for (what, lock) in [
            (
                "look-alike host",
                p.lock
                    .replace(&p.origin, &format!("http://{host}.evil.test:{port}")),
            ),
            (
                "uppercase patch uuid",
                p.lock.replace(UUID, &UUID.to_ascii_uppercase()),
            ),
        ] {
            assert_ne!(lock, p.lock, "[{tag}] {what}");
            std::fs::write(root.join(VLT_LOCK), &lock).unwrap();
            let api = api_with(UUID, PURL);
            let out = run_vex(&bin, root, &online(&api));
            assert_ne!(out.code, Some(0), "[{tag}] {what}: {out}");
            assert_absent(out.doc.as_ref(), PURL);
            assert_eq!(api.view_requests(UUID), 0, "[{tag}] {what}");
        }

        std::fs::write(root.join(VLT_LOCK), format!("\u{feff}{}", p.lock)).unwrap();
        let api = api_with(UUID, PURL);
        let out = run_vex(&bin, root, &online(&api));
        assert_eq!(out.code, Some(2), "[{tag}] BOM lock: {out}");
        assert_eq!(out.envelope["error"]["code"], "manifest_not_found", "{out}");
        api.assert_no_requests();
        std::fs::write(root.join(VLT_LOCK), &p.lock).unwrap();
        assert_ne!(p.lock, p.registry_lock);
        eprintln!("hosted vlt {tag}: all cells OK");
    }
}

#[test]
fn hosted_vlt_checkout_runs_the_shared_manifestless_matrix() {
    let tmp = tempfile::tempdir().unwrap();
    let p = hosted_project(tmp.path(), Era::V1, "matrix");
    let case = VltVexCase {
        socket_bin: binary(),
        tag: "hermetic-v1",
        mode: VltMode::Hosted,
        purl: PURL,
        uuid: UUID,
        files: vec![("package/index.js".to_string(), git_sha256(PATCHED))],
        vulns: VULNS,
        registry_lock: p.registry_lock.clone().into_bytes(),
        registry_manifests: Vec::new(),
        patch_server_url: Some(p.origin.clone()),
    };
    run_vlt_vex_matrix(&p.root, tmp.path(), &case, |checkout| {
        assert!(!checkout.join("node_modules").exists());
        install(checkout, Era::V1.dep_id(), PATCHED);
    });
}

#[test]
fn a_same_version_alias_registry_instance_needs_every_copy_to_verify() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let url = format!(
        "https://patch.socket.dev/patch/npm/{NAME}/{VERSION}/{}/{UUID}/{NAME}-{VERSION}.tgz",
        hosted::TOKEN
    );
    let pin = hosted::sha512_sri(&hosted::patched_tarball());
    let foreign = "~acme~left-pad@1.3.0";
    let lock = hosted::vlt_lock(
        Era::V1,
        &[
            hosted::node(foreign, hosted::UPSTREAM_SHA512, hosted::REGISTRY_URL),
            hosted::node(Era::V1.dep_id(), &pin, &url),
        ],
    )
    .replace(
        "\"options\": {}",
        "\"options\": {\"registries\": {\"acme\": \"https://npm.acme.example/\"}}",
    );
    hosted::write_package_json(root);
    std::fs::write(root.join(VLT_LOCK), lock).unwrap();
    let api = api_with(UUID, PURL);

    let out = run_vex(&binary(), root, &VexRun::online(&api));
    assert_eq!(out.code, Some(1), "not installed: {out}");
    assert_not_attested(&out.envelope, PURL, "package_not_found");

    install(root, Era::V1.dep_id(), PATCHED);
    hosted::install_store(root, foreign, PRISTINE);
    let out = run_vex(&binary(), root, &VexRun::online(&api));
    assert_eq!(out.code, Some(1), "foreign copy pristine: {out}");
    assert_not_attested(&out.envelope, PURL, "not_applied");

    hosted::install_store(root, foreign, PATCHED);
    let out = run_vex(&binary(), root, &VexRun::online(&api));
    assert_eq!(out.code, Some(0), "every copy patched: {out}");
    assert_attested(out.doc(), PURL, UUID, Marker::Redirected, VULNS);
}

// ── vendored ─────────────────────────────────────────────────────────────

const PACKAGE_JSON: &str =
    "{\n  \"name\": \"consumer\",\n  \"dependencies\": {\n    \"left-pad\": \"1.3.0\"\n  }\n}\n";

/// A registry lock of `era` with the root importer edge the vendored
/// backend rewires.
fn vendorable_lock(era: Era) -> String {
    let id = era.dep_id();
    let (version, importer) = match era {
        Era::V1 => ("1", "file~_d"),
        _ => ("0", "file·."),
    };
    format!(
        "{{\n  \"lockfileVersion\": {version},\n  \"options\": {{}},\n  \"nodes\": {{\n    {}\n  \
         }},\n  \"edges\": {{\n    \"{importer} left-pad\": \"prod 1.3.0 {id}\"\n  }}\n}}\n",
        hosted::registry_node(id)
    )
}

fn vendored_rel() -> String {
    format!(".socket/vendor/npm/{UUID}/{NAME}-{VERSION}/node_modules/{NAME}")
}

/// `vendor --offline` over a pristine importer copy; returns the pristine
/// lock.
fn vendored_project(root: &Path, era: Era) -> String {
    std::fs::create_dir_all(root.join(".socket/blobs")).unwrap();
    let lock = vendorable_lock(era);
    std::fs::write(root.join(VLT_LOCK), &lock).unwrap();
    std::fs::write(root.join("package.json"), PACKAGE_JSON).unwrap();
    hosted::install_importer(root, PRISTINE);
    let mut record = view(UUID, PURL);
    record.as_object_mut().unwrap().remove("purl");
    record["exportedAt"] = serde_json::json!("2026-01-01T00:00:00Z");
    std::fs::write(
        root.join(".socket/manifest.json"),
        serde_json::json!({ "patches": { PURL: record } }).to_string(),
    )
    .unwrap();
    std::fs::write(
        root.join(".socket/blobs").join(git_sha256(PATCHED)),
        PATCHED,
    )
    .unwrap();
    let cwd = root.to_str().unwrap().to_string();
    let fixture = prebuilt_common::Server::project(root);
    let (code, env, stderr) = hosted::run_json(
        root,
        &["vendor", "--cwd", &cwd],
        &[("SOCKET_VENDOR_URL", &fixture.uri)],
    );
    assert_eq!(code, 0, "vendor: {env:#}\n{stderr}");
    assert_eq!(env["summary"]["applied"], 1, "vendor: {env:#}");
    assert!(root.join(vendored_rel()).join("index.js").is_file());
    lock
}

/// vlt's install of the vendored lock: the importer copy is the vendored
/// dir (a copy, so the cell runs everywhere).
fn install_vendored(root: &Path) {
    let dest = root.join("node_modules").join(NAME);
    let _ = std::fs::remove_dir_all(&dest);
    std::fs::create_dir_all(&dest).unwrap();
    for file in ["package.json", "index.js"] {
        std::fs::copy(root.join(vendored_rel()).join(file), dest.join(file)).unwrap();
    }
}

#[test]
fn vendored_every_vlt_era_manifestless_evidence_cells() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = binary();
    for (era, tag) in [(Era::V1, "v1"), (Era::V0, "v0")] {
        let root = tmp.path().join(format!("vendored-{tag}"));
        std::fs::create_dir_all(&root).unwrap();
        let pristine_lock = vendored_project(&root, era);
        let wired_lock = hosted::read(&root, VLT_LOCK);
        let wired_pkg = hosted::read(&root, "package.json");
        let state = std::fs::read(root.join(".socket/vendor/state.json")).unwrap();
        strip_manifest(&root);
        strip_ledgers(&root);
        std::fs::remove_dir_all(root.join("node_modules")).unwrap();

        let api = api_with(UUID, PURL);
        let out = run_vex(&bin, &root, &VexRun::online(&api));
        assert_eq!(out.code, Some(0), "[{tag}] vendored: {out}");
        assert_attested(out.doc(), PURL, UUID, Marker::Vendored, VULNS);

        install_vendored(&root);
        let out = run_vex(&bin, &root, &VexRun::online(&api));
        assert_eq!(out.code, Some(0), "[{tag}] installed: {out}");
        assert_attested(out.doc(), PURL, UUID, Marker::Vendored, VULNS);
        std::fs::remove_dir_all(root.join("node_modules")).unwrap();

        let bad = api_with(UUID, "pkg:npm/right-pad@1.3.0");
        let out = run_vex(&bin, &root, &VexRun::online(&bad));
        assert_eq!(out.code, Some(1), "[{tag}] mismatch: {out}");
        assert_not_attested(&out.envelope, PURL, "record_mismatch");

        let out = run_vex(&bin, &root, &VexRun::offline());
        assert_eq!(out.code, Some(1), "[{tag}] offline: {out}");
        assert_not_attested(&out.envelope, PURL, "record_unavailable");

        let member = root.join(vendored_rel()).join("index.js");
        std::fs::write(&member, TAMPERED).unwrap();
        let out = run_vex(&bin, &root, &VexRun::online(&api));
        assert_eq!(out.code, Some(1), "[{tag}] tampered: {out}");
        assert_not_attested(&out.envelope, PURL, "vendor_hash_mismatch");
        assert_absent(out.doc.as_ref(), PURL);
        std::fs::write(&member, PATCHED).unwrap();

        std::fs::write(root.join(".socket/vendor/state.json"), &state).unwrap();
        std::fs::write(root.join(VLT_LOCK), &pristine_lock).unwrap();
        std::fs::write(root.join("package.json"), PACKAGE_JSON).unwrap();
        for no_verify in [false, true] {
            let out = run_vex(
                &bin,
                &root,
                &VexRun {
                    no_verify,
                    ..VexRun::online(&api)
                },
            );
            assert_eq!(out.code, Some(1), "[{tag}] unwired: {out}");
            assert_not_attested(&out.envelope, PURL, "vendor_unwired");
            assert_absent(out.doc.as_ref(), PURL);
        }
        assert_ne!(wired_lock, pristine_lock);
        assert_ne!(wired_pkg, PACKAGE_JSON);
        eprintln!("vendored vlt {tag}: all cells OK");
    }
}

/// Run `args` in `root`; `(exit code, stdout, stderr)`.
fn run_raw(root: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = hosted::scrubbed_cli();
    cmd.args(args).current_dir(root);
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

/// A git or tarball dependency's lock key is its URL in vlt's encoding,
/// with the userinfo and the query in full. `vendor` and `vex` name such
/// a node when it installs the vendored release too. No output of either
/// shows the URL's credentials, in either DepID grammar, and each still
/// names the node (#2678).
#[test]
fn a_vlt_lock_key_is_named_without_the_credential_of_its_url() {
    const USERINFO: &str = "s3cr3tT0kenValue123";
    const QUERY: &str = "q8Zx7SigValue456";
    const PRODUCT: &str = "pkg:generic/consumer@1.0.0";
    let git = format!("git+http://ci-user:{USERINFO}@127.0.0.1:18440/left-pad.git#v1.3.0");
    let remote =
        format!("http://ci-user:{USERINFO}@127.0.0.1:18440/left-pad-1.3.0.tgz?token={QUERY}");
    let tmp = tempfile::tempdir().unwrap();
    for (era, tag) in [(Era::V1, "v1"), (Era::V0, "v0")] {
        // The declared specifier, the node's key as vlt writes it, and
        // the key as a message shows it.
        let (importer, rows) = match era {
            Era::V1 => (
                "file~_d",
                [
                    (
                        &git,
                        format!(
                            "git~git_phttp_c++ci-user_c{USERINFO}@127.0.0.1_c18440+left-pad.git~v1.3.0"
                        ),
                        "git~git_phttp_c++<redacted>@127.0.0.1_c18440+left-pad.git~v1.3.0",
                    ),
                    (
                        &remote,
                        format!(
                            "remote~http_c++ci-user_c{USERINFO}@127.0.0.1_c18440+left-pad-1.3.0.tgz_mtoken={QUERY}"
                        ),
                        "remote~http_c++<redacted>@127.0.0.1_c18440+left-pad-1.3.0.tgz_mtoken=<redacted>",
                    ),
                ],
            ),
            _ => (
                "file·.",
                [
                    (
                        &git,
                        format!(
                            "git·git%2Bhttp%3A§§ci-user%3A{USERINFO}@127.0.0.1%3A18440§left-pad.git·v1.3.0"
                        ),
                        "git·git%2Bhttp%3A§§<redacted>@127.0.0.1%3A18440§left-pad.git·v1.3.0",
                    ),
                    (
                        &remote,
                        format!(
                            "remote·http%3A§§ci-user%3A{USERINFO}@127.0.0.1%3A18440§left-pad-1.3.0.tgz%3Ftoken%3D{QUERY}"
                        ),
                        "remote·http%3A§§<redacted>@127.0.0.1%3A18440§left-pad-1.3.0.tgz%3Ftoken%3D<redacted>",
                    ),
                ],
            ),
        };
        for (n, (spec, key, shown)) in rows.iter().enumerate() {
            let root = tmp.path().join(format!("{tag}-{n}"));
            std::fs::create_dir_all(&root).unwrap();
            vendored_project(&root, era);
            // `vlt install` after the project gains a second dependency
            // on the release, from outside the registry: its node, and
            // the root's edge to it.
            let lock = hosted::read(&root, VLT_LOCK)
                .replacen(
                    "\"nodes\": {\n",
                    &format!("\"nodes\": {{\n    \"{key}\": [0,\"{NAME}\"],\n"),
                    1,
                )
                .replacen(
                    "\"edges\": {\n",
                    &format!("\"edges\": {{\n    \"{importer} lp\": \"prod {spec} {key}\",\n"),
                    1,
                );
            assert!(lock.contains(&format!("\"{key}\": [")) && lock.contains(" lp\": \"prod "));
            std::fs::write(root.join(VLT_LOCK), lock).unwrap();
            let package_json = hosted::read(&root, "package.json").replacen(
                "\"dependencies\": {",
                &format!("\"dependencies\": {{\n    \"lp\": \"{spec}\","),
                1,
            );
            assert!(package_json.contains("\"lp\": "));
            std::fs::write(root.join("package.json"), package_json).unwrap();

            let fixture = prebuilt_common::Server::project(&root);
            let env = [("SOCKET_VENDOR_URL", fixture.uri.as_str())];
            for (args, names_the_node) in [
                (&["vex", "--offline", "--product", PRODUCT][..], true),
                (
                    &["vex", "--offline", "--product", PRODUCT, "--verbose"],
                    true,
                ),
                (
                    &[
                        "vex",
                        "--offline",
                        "--product",
                        PRODUCT,
                        "--json",
                        "--output",
                        "out.vex.json",
                    ],
                    true,
                ),
                (
                    &["vex", "--offline", "--product", PRODUCT, "--silent"],
                    false,
                ),
                (&["vendor"], true),
                (&["vendor", "--dry-run"], true),
                (&["vendor", "--json"], true),
                (&["vendor", "--silent"], true),
            ] {
                let (code, stdout, stderr) = run_raw(&root, args, &env);
                let output = format!("stdout:\n{stdout}\nstderr:\n{stderr}");
                assert_eq!(code, 1, "[{tag}] {args:?}: {output}");
                for hidden in [USERINFO, QUERY] {
                    assert!(
                        !output.contains(hidden),
                        "[{tag}] {args:?} shows a credential of the node's URL:\n{output}"
                    );
                }
                assert_eq!(
                    output.contains(shown),
                    names_the_node,
                    "[{tag}] {args:?} names the node as {shown}:\n{output}"
                );
            }
        }
    }
}

#[test]
fn vendored_vlt_checkout_runs_the_shared_manifestless_matrix() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    std::fs::create_dir_all(&root).unwrap();
    let registry_lock = vendored_project(&root, Era::V1);
    let case = VltVexCase {
        socket_bin: binary(),
        tag: "hermetic-vendored-v1",
        mode: VltMode::Vendored,
        purl: PURL,
        uuid: UUID,
        files: vec![("package/index.js".to_string(), git_sha256(PATCHED))],
        vulns: VULNS,
        registry_lock: registry_lock.into_bytes(),
        registry_manifests: vec![("package.json".to_string(), PACKAGE_JSON.as_bytes().to_vec())],
        patch_server_url: None,
    };
    run_vlt_vex_matrix(&root, tmp.path(), &case, |checkout| {
        assert!(!checkout.join("node_modules").exists());
        install_vendored(checkout);
    });
}
