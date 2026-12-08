//! End-to-end tests for vendored-patch awareness in `socket-patch vex`.
//!
//! A `socket-patch vendor` run ejects the patched package into a committed
//! `.socket/vendor/<eco>/<uuid>/<artifact>` recorded in
//! `.socket/vendor/state.json` — after which the installed tree is expected
//! to be UN-patched (the lockfile consumes the vendored copy). `vex` must
//! attest those patches from the committed artifact:
//!
//!   1. vendored PURL attested with NO installed tree, impact statement
//!      carries the "(vendored)" marker
//!   2. tampered vendored artifact → omitted, envelope skip reason
//!      `vendor_hash_mismatch`
//!   3. vendored and agent-mode patches attest side by side with no
//!      manifest `setup` section, the vendored one marked "(vendored)"
//!   4. legacy `.socket/go-patches/` redirect regression: an apply-redirected
//!      Go patch verifies against the redirect copy dir, not the (pristine)
//!      module cache
//!   5. detached entries (vendored, ledger-only — `scan --mode vendored`
//!      writes no manifest): attested from the ledger's embedded record
//!      with no manifest at all
//!   6. the cross-ecosystem matrix: one detached entry per vendor-backend
//!      ecosystem (npm/cargo/golang/composer/gem/pypi/nuget/maven), each
//!      verified against its real artifact shape and attested `(vendored)`

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use socket_patch_core::manifest::schema::{
    PatchFileInfo, PatchManifest, PatchRecord, VulnerabilityInfo,
};
use socket_patch_core::vendor::state::{
    VendorArtifact, VendorEntry, VendorState, WiringAction, WiringRecord,
};

/// Canonical-grammar patch UUID — the vendored-artifact verifier validates
/// the uuid path level, so fixtures must use the real shape.
const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

#[path = "common/mod.rs"]
mod common;
use common::sha256_hex;

/// CLI invocation through the shared hermetic builder (same rationale as
/// `e2e_vex.rs`: explicit flags must be the sole source of truth).
fn cli() -> Command {
    common::hermetic::binary_command()
}

/// Write `manifest` to `<cwd>/.socket/manifest.json`.
fn write_manifest(cwd: &Path, manifest: &PatchManifest) {
    let dir = cwd.join(".socket");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(manifest).unwrap(),
    )
    .unwrap();
}

/// Patch record with one file and one vulnerability.
fn make_record(
    uuid: &str,
    file_name: &str,
    after_hash: &str,
    vuln_id: &str,
    cves: &[&str],
) -> PatchRecord {
    let mut files = HashMap::new();
    files.insert(
        file_name.to_string(),
        PatchFileInfo {
            before_hash: "a".repeat(64),
            after_hash: after_hash.to_string(),
            mode: None,
        },
    );
    let mut vulns = HashMap::new();
    vulns.insert(
        vuln_id.to_string(),
        VulnerabilityInfo {
            cves: cves.iter().map(|s| s.to_string()).collect(),
            summary: "test summary".to_string(),
            severity: "high".to_string(),
            description: "test description".to_string(),
        },
    );
    PatchRecord {
        uuid: uuid.to_string(),
        exported_at: "2024-01-01T00:00:00Z".to_string(),
        files,
        vulnerabilities: vulns,
        description: format!("Patch {uuid}"),
        license: "MIT".to_string(),
        tier: "free".to_string(),
    }
}

/// The consumer manifest the cargo fixtures wire their `[patch]` into.
const CARGO_MANIFEST_HEAD: &str =
    "[package]\nname = \"app\"\nversion = \"1.0.0\"\n\n[dependencies]\nserde = \"1\"\n\n";

/// The serde artifact every cargo-shaped fixture below vendors.
fn serde_artifact_rel() -> String {
    format!(".socket/vendor/cargo/{UUID}/serde-1.0.0")
}

/// Wire the vendored serde crate the way `vendor`'s cargo backend does
/// (the root `Cargo.toml`'s `[patch.crates-io]`) and return the ledger's
/// record of that edit.
///
/// Every vendor-ledger fixture carries live wiring because `vex` now only
/// honors a ledger entry whose committed artifact some lockfile/config
/// still references: an entry whose wiring is gone (a reverted lockfile
/// with the artifact and ledger left behind) is omitted as
/// `vendor_unwired` — see `unwired_vendor_ledger_entry_is_not_attested`.
fn write_cargo_wiring(cwd: &Path) -> WiringRecord {
    std::fs::write(
        cwd.join("Cargo.toml"),
        format!(
            "{CARGO_MANIFEST_HEAD}[patch.crates-io]\nserde = {{ path = \"{}\" }}\n",
            serde_artifact_rel()
        ),
    )
    .unwrap();
    WiringRecord {
        file: "Cargo.toml".to_string(),
        kind: "cargo_patch_entry".to_string(),
        action: WiringAction::Added,
        key: Some("serde".to_string()),
        original: None,
        new: None,
    }
}

/// Write a `.socket/vendor/state.json` ledger with one cargo-style
/// (dir-shaped) entry for `purl` whose artifact lives at `rel_path`, plus
/// the entry's live root `Cargo.toml` wiring.
fn write_vendor_state(cwd: &Path, purl: &str, rel_path: &str) {
    let wiring = write_cargo_wiring(cwd);
    let mut state = VendorState::new();
    state.entries.insert(
        purl.to_string(),
        VendorEntry::new(
            "cargo".to_string(),
            purl.to_string(),
            UUID.to_string(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: rel_path.to_string(),
                sha256: String::new(),
                size: None,
                platform_locked: None,
                file_inventory: None,
            },
            vec![wiring],
        ),
    );
    let dir = cwd.join(".socket/vendor");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();
}

/// Lay down a vendored cargo-style dir artifact containing `src/lib.rs`
/// with `content`; returns the project-relative artifact path.
fn write_vendored_dir(cwd: &Path, content: &[u8]) -> String {
    let rel = serde_artifact_rel();
    let dir = cwd.join(&rel).join("src");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("lib.rs"), content).unwrap();
    rel
}

// ──────────────────────────────────────────────────────────────────────
// 1. vendored attestation with NO installed tree
// ──────────────────────────────────────────────────────────────────────

#[test]
fn vendored_purl_attested_with_no_installed_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let purl = "pkg:cargo/serde@1.0.0";

    let patched = b"patched vendored source\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let rel = write_vendored_dir(cwd, patched);
    write_vendor_state(cwd, purl, &rel);

    // No installed tree (no target/, no registry copy) — only the wiring
    // Cargo.toml and the vendored artifact are on disk.
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        purl.to_string(),
        make_record(
            UUID,
            "src/lib.rs",
            &after_hash,
            "GHSA-vend-aaaa",
            &["CVE-2024-1"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "vendored patch must verify with no installed tree. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc: Value = serde_json::from_slice(&out.stdout).expect("VEX JSON on stdout");
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "the vendored patch must be attested");
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-vend-aaaa");
    assert_eq!(stmts[0]["status"], "not_affected");
    let subs = stmts[0]["products"][0]["subcomponents"].as_array().unwrap();
    assert_eq!(subs[0]["@id"], purl);
    let impact = stmts[0]["impact_statement"].as_str().unwrap();
    assert_eq!(
        impact,
        format!("Patched via Socket patch {UUID} (vendored)"),
        "vendored attestation must carry the (vendored) marker"
    );
}

// ──────────────────────────────────────────────────────────────────────
// 2. tampered vendored artifact → omitted with vendor_hash_mismatch
// ──────────────────────────────────────────────────────────────────────

#[test]
fn tampered_vendored_artifact_omitted_with_vendor_hash_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let purl = "pkg:cargo/serde@1.0.0";

    // The artifact on disk does NOT hash to the manifest's afterHash.
    let after_hash = compute_git_sha256_from_bytes(b"what the patch should contain\n");
    let rel = write_vendored_dir(cwd, b"tampered bytes\n");
    write_vendor_state(cwd, purl, &rel);

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        purl.to_string(),
        make_record(
            UUID,
            "src/lib.rs",
            &after_hash,
            "GHSA-vend-bbbb",
            &["CVE-2024-2"],
        ),
    );
    write_manifest(cwd, &manifest);

    let vex_path = cwd.join("out.vex.json");
    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");

    // The only patch failed verification → soft "nothing to attest".
    assert_eq!(
        out.status.code(),
        Some(1),
        "tampered vendored artifact must not be attested. stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
    assert_eq!(env["status"], "error");
    assert_eq!(env["error"]["code"], "no_applicable_patches");
    // The omission surfaces as a skipped event whose errorCode carries the
    // vendor routing tag (same surfacing shape as installed-tree failures).
    let events = env["events"].as_array().unwrap();
    let skipped = events
        .iter()
        .find(|e| e["action"] == "skipped" && e["purl"] == purl)
        .expect("expected a skipped event for the tampered vendored patch");
    assert_eq!(
        skipped["errorCode"], "vendor_hash_mismatch",
        "the vendor verification reason must land in errorCode. event:\n{skipped}"
    );
    assert!(
        !vex_path.exists(),
        "no VEX doc may be written when nothing attests"
    );
}

// ──────────────────────────────────────────────────────────────────────
// 3. vendored + agent-mode patches attest together — no manifest `setup`
// section is needed for either
// ──────────────────────────────────────────────────────────────────────

#[test]
fn vendored_and_agent_patches_attest_without_setup_config() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let vendored_purl = "pkg:cargo/serde@1.0.0";

    let patched = b"patched vendored source\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let rel = write_vendored_dir(cwd, patched);
    write_vendor_state(cwd, vendored_purl, &rel);

    // An agent-mode npm patch that VERIFIES against node_modules, with no
    // install hook and no manifest `setup` section: it attests too.
    let nm_pkg = cwd.join("node_modules/applied-pkg");
    std::fs::create_dir_all(&nm_pkg).unwrap();
    std::fs::write(
        nm_pkg.join("package.json"),
        r#"{"name":"applied-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    let npm_patched = b"patched npm index";
    let npm_after = compute_git_sha256_from_bytes(npm_patched);
    std::fs::write(nm_pkg.join("index.js"), npm_patched).unwrap();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        vendored_purl.to_string(),
        make_record(
            UUID,
            "src/lib.rs",
            &after_hash,
            "GHSA-vend-cccc",
            &["CVE-2024-3"],
        ),
    );
    manifest.patches.insert(
        "pkg:npm/applied-pkg@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            &npm_after,
            "GHSA-npm-control",
            &["CVE-2024-4"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "both patches must attest without any manifest setup section. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).unwrap();
    let doc: Value = serde_json::from_str(&stdout).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        2,
        "the vendored patch and the applied agent-mode npm patch both attest. doc:\n{stdout}"
    );
    assert_eq!(
        impact_for(stmts, "GHSA-vend-cccc"),
        format!("Patched via Socket patch {UUID} (vendored)")
    );
    assert!(
        !impact_for(stmts, "GHSA-npm-control").contains("(vendored)"),
        "the agent-mode npm patch is not vendored:\n{stdout}"
    );
}

/// The impact statement of the one statement naming `vuln`.
fn impact_for(stmts: &[Value], vuln: &str) -> String {
    let hits: Vec<&Value> = stmts
        .iter()
        .filter(|s| s["vulnerability"]["name"] == vuln)
        .collect();
    assert_eq!(hits.len(), 1, "exactly one statement for {vuln}: {stmts:?}");
    hits[0]["impact_statement"].as_str().unwrap().to_string()
}

/// The "(vendored)" phrasing must survive `--no-verify`: it is about how
/// the patch persists — the committed `.socket/vendor/` artifact + lockfile
/// wiring — not about whether this run hashed it. The vendored classification comes from the committed ledger,
/// which `--no-verify` can read without hashing anything (the artifact dir
/// is deliberately ABSENT here to pin that no hashing happens).
#[test]
fn vendored_marker_survives_no_verify() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let vendored_purl = "pkg:cargo/serde@1.0.0";

    // Ledger + its live config wiring only — no artifact on disk.
    // `--no-verify` must not care about the (absent) bytes; it still
    // requires the WIRING (a gate, not a hash), which write_vendor_state
    // lays down.
    write_vendor_state(cwd, vendored_purl, ".socket/vendor/cargo/absent");

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        vendored_purl.to_string(),
        make_record(
            UUID,
            "src/lib.rs",
            &"b".repeat(64),
            "GHSA-vend-dddd",
            &["CVE-2024-6"],
        ),
    );
    // An agent-mode npm patch: `--no-verify` trusts the manifest, so it
    // attests too — without the vendored marker.
    manifest.patches.insert(
        "pkg:npm/unconfigured-pkg@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            &"c".repeat(64),
            "GHSA-npm-control",
            &["CVE-2024-7"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--no-verify",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "--no-verify must attest the vendored patch. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).unwrap();
    let doc: Value = serde_json::from_str(&stdout).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        2,
        "--no-verify attests every manifest patch. doc:\n{stdout}"
    );
    assert_eq!(
        impact_for(stmts, "GHSA-vend-dddd"),
        format!("Patched via Socket patch {UUID} (vendored); not verified on disk"),
        "--no-verify must not lose the (vendored) provenance marker, and says what it skipped"
    );
    assert!(
        !impact_for(stmts, "GHSA-npm-control").contains("(vendored)"),
        "the agent-mode npm patch is not vendored:\n{stdout}"
    );
    assert!(
        impact_for(stmts, "GHSA-npm-control").ends_with("; not verified on disk"),
        "the agent-mode npm patch was not verified either:\n{stdout}"
    );
}

// ──────────────────────────────────────────────────────────────────────
// 4. legacy go-patches redirect regression — an apply-redirected Go patch
// must verify against the `.socket/go-patches/` copy dir (the bytes the
// build consumes), not the pristine module cache. Without the redirect
// synthesis the crawler resolves nothing here (empty GOMODCACHE) and the
// patch is silently dropped as package_not_found → exit 1.
// ──────────────────────────────────────────────────────────────────────

#[test]
fn golang_go_patches_redirect_attested_without_module_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let module = "github.com/foo/bar";
    let version = "v1.4.2";
    let purl = format!("pkg:golang/{module}@{version}");

    // A real go.mod (required by ensure_replace_entry) + the socket-owned
    // replace directive exactly as `apply`'s redirect backend writes it.
    std::fs::write(
        cwd.join("go.mod"),
        format!("module example.com/app\n\ngo 1.21\n\nrequire {module} {version}\n"),
    )
    .unwrap();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(
            socket_patch_core::vendor::go_mod_edit::ensure_replace_entry(
                cwd,
                module,
                version,
                socket_patch_core::vendor::go_mod_edit::GO_PATCHES_DIR,
                false,
            ),
        )
        .expect("write go.mod replace");

    // The patched copy dir the redirect points at.
    let patched = b"package bar // patched\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let copy_dir = cwd.join(format!(".socket/go-patches/{module}@{version}"));
    std::fs::create_dir_all(&copy_dir).unwrap();
    std::fs::write(copy_dir.join("bar.go"), patched).unwrap();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        purl.clone(),
        make_record(
            "22222222-2222-4222-8222-222222222222",
            "bar.go",
            &after_hash,
            "GHSA-go-redirect",
            &["CVE-2024-5"],
        ),
    );
    write_manifest(cwd, &manifest);

    // Hermetic, EMPTY module cache: the pristine module is nowhere on disk,
    // exactly like a fresh checkout that only ran the redirect apply.
    let empty_cache = tmp.path().join("empty-gomodcache");
    std::fs::create_dir_all(&empty_cache).unwrap();

    let out = cli()
        .env("GOMODCACHE", &empty_cache)
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:golang/example.com/app@v0.0.1",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "an apply-redirected go patch must be attested from the go-patches \
         copy dir even with no module cache. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "the redirected go patch must be attested");
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-go-redirect");
    let subs = stmts[0]["products"][0]["subcomponents"].as_array().unwrap();
    assert_eq!(subs[0]["@id"], purl);
    // Redirect copies are applied (machine-local), NOT vendored — the
    // phrasing must stay the plain form.
    let impact = stmts[0]["impact_statement"].as_str().unwrap();
    assert!(
        !impact.contains("(vendored)"),
        "a go-patches redirect is not a vendored artifact: {impact}"
    );
}

// ──────────────────────────────────────────────────────────────────────
// 5. detached entries (vendored, ledger-only — `scan --mode vendored`
//    writes no manifest): no manifest at all
// ──────────────────────────────────────────────────────────────────────

/// Ledger writer for the detached shape: `detached: true` plus the
/// embedded record that replaces the manifest as verification source, and
/// the entry's live root `Cargo.toml` wiring.
fn write_detached_vendor_state(cwd: &Path, purl: &str, rel_path: &str, record: PatchRecord) {
    let wiring = write_cargo_wiring(cwd);
    let mut state = VendorState::new();
    state.entries.insert(
        purl.to_string(),
        VendorEntry {
            detached: true,
            record: Some(record),
            ..VendorEntry::new(
                "cargo".to_string(),
                purl.to_string(),
                UUID.to_string(),
                VendorArtifact {
                    yarn_berry10c0: None,
                    path: rel_path.to_string(),
                    sha256: String::new(),
                    size: None,
                    platform_locked: None,
                    file_inventory: None,
                },
                vec![wiring],
            )
        },
    );
    let dir = cwd.join(".socket/vendor");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();
}

/// A detached vendored patch has NO manifest record — `vex` must attest it
/// from the ledger's embedded record + the committed artifact, even when
/// `.socket/manifest.json` does not exist at all.
#[test]
fn detached_entry_attested_without_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let purl = "pkg:cargo/serde@1.0.0";

    let patched = b"patched detached source\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let rel = write_vendored_dir(cwd, patched);
    let record = make_record(
        UUID,
        "src/lib.rs",
        &after_hash,
        "GHSA-deta-aaaa",
        &["CVE-2026-3"],
    );
    write_detached_vendor_state(cwd, purl, &rel, record);
    assert!(
        !cwd.join(".socket/manifest.json").exists(),
        "fixture sanity: detached-only project has no manifest"
    );

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "detached vendored patch must attest with no manifest. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("VEX JSON on stdout");
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "the detached patch must be attested: {doc}");
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-deta-aaaa");
    assert_eq!(stmts[0]["status"], "not_affected");
    let subs = stmts[0]["products"][0]["subcomponents"].as_array().unwrap();
    assert_eq!(subs[0]["@id"], purl);
    assert_eq!(
        stmts[0]["impact_statement"].as_str().unwrap(),
        format!("Patched via Socket patch {UUID} (vendored)"),
        "detached attestation carries the (vendored) marker"
    );
}

/// Fail-closed parity with the manifest-tracked flow: a tampered detached
/// artifact is OMITTED (the embedded record's afterHashes are the oracle),
/// and with nothing else to attest the command reports
/// no_applicable_patches.
#[test]
fn tampered_detached_artifact_omitted() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let purl = "pkg:cargo/serde@1.0.0";

    let after_hash = compute_git_sha256_from_bytes(b"what the patch should contain\n");
    let rel = write_vendored_dir(cwd, b"tampered detached bytes\n");
    let record = make_record(
        UUID,
        "src/lib.rs",
        &after_hash,
        "GHSA-deta-bbbb",
        &["CVE-2026-4"],
    );
    write_detached_vendor_state(cwd, purl, &rel, record);

    let vex_path = cwd.join("out.vex.json");
    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert_eq!(
        out.status.code(),
        Some(1),
        "tampered-only ⇒ no_applicable_patches (exit 1). stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let env: Value = serde_json::from_slice(&out.stdout).expect("vex --json emits an envelope");
    assert_eq!(env["status"], "error", "{env}");
    assert_eq!(env["error"]["code"], "no_applicable_patches", "{env}");
    // Same surfacing shape as the manifest-tracked tamper test: a skipped
    // event whose errorCode carries the vendor verification reason.
    let events = env["events"].as_array().unwrap();
    let skipped = events
        .iter()
        .find(|e| e["action"] == "skipped" && e["purl"] == purl)
        .unwrap_or_else(|| panic!("expected a skipped event for the tampered purl: {env}"));
    assert_eq!(
        skipped["errorCode"], "vendor_hash_mismatch",
        "tamper must surface as vendor_hash_mismatch: {skipped}"
    );
    assert!(!vex_path.exists(), "no document for an all-failed run");
}

// ──────────────────────────────────────────────────────────────────────
// 6. cross-ecosystem matrix — every vendor-backend ecosystem attests
// ──────────────────────────────────────────────────────────────────────

/// Write a single-member `.tgz` (the npm artifact shape) at `dest` and
/// return its bytes for the ledger sha256.
fn write_member_tgz(dest: &Path, member: &str, bytes: &[u8]) -> Vec<u8> {
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    let mut out = Vec::new();
    {
        let enc = flate2::write::GzEncoder::new(&mut out, flate2::Compression::new(6));
        let mut builder = tar::Builder::new(enc);
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, member, bytes).unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    std::fs::write(dest, &out).unwrap();
    out
}

/// Minimal STORED-entry (no compression) zip writer — local headers +
/// central directory + EOCD — and returns the bytes for the ledger sha256.
/// The production reader (`vendor::verify`'s bounded `read_zip_to_map` over `zip::ZipArchive`,
/// which handles `.whl`/`.nupkg`/`.jar` alike) is the code under test;
/// hand-rolling the writer keeps this test crate off a zip-writer dependency
/// while still producing honest zip-family artifacts.
fn write_stored_zip(dest: &Path, members: &[(&str, &[u8])]) -> Vec<u8> {
    fn push_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, bytes) in members {
        let offset = out.len() as u32;
        let crc = {
            let mut crc = flate2::Crc::new();
            crc.update(bytes);
            crc.sum()
        };
        let len = bytes.len() as u32;
        // Local file header (method 0 = stored, zeroed DOS timestamp).
        push_u32(&mut out, 0x0403_4b50);
        push_u16(&mut out, 20);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u32(&mut out, crc);
        push_u32(&mut out, len);
        push_u32(&mut out, len);
        push_u16(&mut out, name.len() as u16);
        push_u16(&mut out, 0);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(bytes);
        // Matching central-directory record.
        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, crc);
        push_u32(&mut central, len);
        push_u32(&mut central, len);
        push_u16(&mut central, name.len() as u16);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    // End of central directory.
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, members.len() as u16);
    push_u16(&mut out, members.len() as u16);
    push_u32(&mut out, cd_size);
    push_u32(&mut out, cd_offset);
    push_u16(&mut out, 0);
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    std::fs::write(dest, &out).unwrap();
    out
}

/// Wire vendored artifact `rel` (`.socket/vendor/<eco>/<uuid>/<leaf>`) for
/// `purl` into `cwd` in its ecosystem's REAL vendored shape — the lockfile /
/// config line each vendor backend writes — and return the ledger's record
/// of that edit. Each ecosystem gets its own file, so every matrix row's
/// liveness is proven independently (`vex` omits a ledger entry no
/// lockfile/config references as `vendor_unwired`).
fn write_matrix_wiring(cwd: &Path, eco: &str, uuid: &str, rel: &str) -> WiringRecord {
    let (file, kind, text) = match eco {
        "npm" => (
            "package-lock.json",
            "npm_lock_entry",
            serde_json::json!({
                "name": "app",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": { "name": "app", "version": "1.0.0" },
                    "node_modules/lodash": {
                        "version": "4.17.21",
                        "resolved": format!("file:{rel}"),
                        "integrity": "sha512-cGF0Y2hlZA=="
                    }
                }
            })
            .to_string(),
        ),
        "cargo" => (
            "Cargo.toml",
            "cargo_patch_entry",
            format!("{CARGO_MANIFEST_HEAD}[patch.crates-io]\nserde = {{ path = \"{rel}\" }}\n"),
        ),
        "golang" => (
            "go.mod",
            "go_replace",
            format!(
                "module example.com/app\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n\n\
                 replace github.com/foo/bar v1.4.2 => ./{rel}\n"
            ),
        ),
        "composer" => (
            "composer.lock",
            "composer_lock_package",
            serde_json::json!({
                "packages": [{
                    "name": "monolog/monolog",
                    "version": "2.9.1",
                    "dist": { "type": "path", "url": rel, "reference": uuid },
                    "transport-options": { "symlink": false }
                }],
                "packages-dev": []
            })
            .to_string(),
        ),
        "gem" => (
            "Gemfile.lock",
            "gemfile_lock_spec",
            format!(
                "PATH\n  remote: {rel}\n  specs:\n    rack (3.2.6)\n\nGEM\n  remote: \
                 https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  \
                 rack (= 3.2.6)!\n"
            ),
        ),
        "pypi" => (
            "requirements.txt",
            "requirements_line",
            format!("./{rel}  # socket-patch vendor: six==1.16.0\n"),
        ),
        "nuget" => (
            "nuget.config",
            "nuget_config_source",
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  \
                 <packageSources>\n    <add key=\"socket-patch-{uuid}\" \
                 value=\".socket/vendor/nuget/{uuid}\" />\n  </packageSources>\n  \
                 <packageSourceMapping>\n    <packageSource key=\"socket-patch-{uuid}\">\n      \
                 <package pattern=\"Newtonsoft.Json\" />\n    </packageSource>\n  \
                 </packageSourceMapping>\n</configuration>\n"
            ),
        ),
        "maven" => (
            "pom.xml",
            "maven_pom_repository",
            format!(
                "<project>\n  <groupId>com.example</groupId>\n  <artifactId>app</artifactId>\n  \
                 <version>1.0.0</version>\n  <repositories>\n    <repository>\n      \
                 <id>socket-patch-vendor-{uuid}</id>\n      \
                 <url>file://${{project.basedir}}/.socket/vendor/maven/{uuid}</url>\n    \
                 </repository>\n  </repositories>\n  <dependencies>\n    <dependency>\n      \
                 <groupId>com.example</groupId>\n      <artifactId>app-lib</artifactId>\n      \
                 <version>1.0.0</version>\n    </dependency>\n  </dependencies>\n</project>\n"
            ),
        ),
        other => panic!("no wiring shape for {other}"),
    };
    if eco == "gem" {
        // The gem backend edits a pair: bundler takes the gem from the path
        // the Gemfile declaration names, so the lock section alone wires
        // nothing.
        std::fs::write(
            cwd.join("Gemfile"),
            format!(
                "source \"https://rubygems.org\"\n\ngem \"rack\", \"3.2.6\", path: \"{rel}\"\n"
            ),
        )
        .unwrap();
    }
    let path = cwd.join(file);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    WiringRecord {
        file: file.to_string(),
        kind: kind.to_string(),
        action: WiringAction::Rewritten,
        key: None,
        original: None,
        new: None,
    }
}

/// Write `content` at `rel/inner` under `cwd` (the dir-shaped artifact
/// ecosystems: cargo / golang / composer / gem).
fn write_dir_artifact(cwd: &Path, rel: &str, inner: &str, content: &[u8]) {
    let file = cwd.join(rel).join(inner);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, content).unwrap();
}

/// A detached-style ledger entry (embedded record instead of a manifest
/// one) for the matrix test. `sha256` is empty for dir-shaped artifacts,
/// mirroring what each vendor backend records.
fn detached_matrix_entry(
    eco: &str,
    purl: &str,
    uuid: &str,
    rel_path: &str,
    sha256: String,
    record: PatchRecord,
    wiring: WiringRecord,
) -> VendorEntry {
    VendorEntry {
        detached: true,
        record: Some(record),
        ..VendorEntry::new(
            eco.to_string(),
            purl.to_string(),
            uuid.to_string(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: rel_path.to_string(),
                sha256,
                size: None,
                platform_locked: None,
                file_inventory: None,
            },
            vec![wiring],
        )
    }
}

/// One detached vendored patch per ecosystem with a vendor backend —
/// including the registry-protocol newcomers nuget (flat-feed `.nupkg`) and
/// maven (maven2-layout `.jar`) — laid down in each ecosystem's REAL
/// artifact shape (dir / tarball / zip-family) with matching afterHashes,
/// then ONE `vex` run must attest all of them `(vendored)` from the ledger
/// alone: no manifest, no installed trees.
#[test]
fn detached_vendor_matrix_attests_every_vendor_ecosystem() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    // (eco, purl, uuid, ghsa, manifest file key, artifact leaf) — leaves
    // follow the per-ecosystem conventions in `vendor::path`'s module table.
    struct Case {
        eco: &'static str,
        purl: &'static str,
        uuid: &'static str,
        ghsa: &'static str,
        file_key: &'static str,
        leaf: &'static str,
    }
    let cases = [
        Case {
            eco: "npm",
            purl: "pkg:npm/lodash@4.17.21",
            uuid: "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a",
            ghsa: "GHSA-mtrx-npm-0001",
            file_key: "package/index.js",
            leaf: "lodash-4.17.21.tgz",
        },
        Case {
            eco: "cargo",
            purl: "pkg:cargo/serde@1.0.190",
            uuid: "1b1b1b1b-1111-4111-8111-1b1b1b1b1b1b",
            ghsa: "GHSA-mtrx-cargo-0002",
            file_key: "src/lib.rs",
            leaf: "serde-1.0.190",
        },
        Case {
            eco: "golang",
            purl: "pkg:golang/github.com/foo/bar@v1.4.2",
            uuid: "2c2c2c2c-1111-4111-8111-2c2c2c2c2c2c",
            ghsa: "GHSA-mtrx-go-0003",
            file_key: "bar.go",
            leaf: "github.com/foo/bar@v1.4.2",
        },
        Case {
            eco: "composer",
            purl: "pkg:composer/monolog/monolog@2.9.1",
            uuid: "3d3d3d3d-1111-4111-8111-3d3d3d3d3d3d",
            ghsa: "GHSA-mtrx-php-0004",
            file_key: "src/Logger.php",
            leaf: "monolog/monolog@2.9.1",
        },
        Case {
            eco: "gem",
            purl: "pkg:gem/rack@3.2.6",
            uuid: "4e4e4e4e-1111-4111-8111-4e4e4e4e4e4e",
            ghsa: "GHSA-mtrx-gem-0005",
            file_key: "lib/rack.rb",
            leaf: "rack-3.2.6",
        },
        Case {
            eco: "pypi",
            purl: "pkg:pypi/six@1.16.0",
            uuid: "5f5f5f5f-1111-4111-8111-5f5f5f5f5f5f",
            ghsa: "GHSA-mtrx-py-0006",
            file_key: "six.py",
            leaf: "six-1.16.0-py2.py3-none-any.whl",
        },
        Case {
            eco: "nuget",
            purl: "pkg:nuget/newtonsoft.json@13.0.3",
            uuid: "6a6a6a6a-1111-4111-8111-6a6a6a6a6a6a",
            ghsa: "GHSA-mtrx-net-0007",
            file_key: "lib/net6.0/Newtonsoft.Json.dll",
            leaf: "newtonsoft.json.13.0.3.nupkg",
        },
        Case {
            eco: "maven",
            purl: "pkg:maven/com.example/app-lib@1.0.0",
            uuid: "7b7b7b7b-1111-4111-8111-7b7b7b7b7b7b",
            ghsa: "GHSA-mtrx-jvm-0008",
            file_key: "com/example/Patched.class",
            leaf: "com/example/app-lib/1.0.0/app-lib-1.0.0.jar",
        },
    ];

    let mut state = VendorState::new();
    for case in &cases {
        // Distinct patched bytes per ecosystem so a cross-wired artifact
        // (wrong entry pointing at another eco's file) cannot pass by hash
        // coincidence.
        let patched = format!("patched {} bytes\n", case.eco).into_bytes();
        let rel = format!(".socket/vendor/{}/{}/{}", case.eco, case.uuid, case.leaf);
        // Materialize the real artifact shape the eco's vendor backend
        // commits: npm → .tgz, pypi/nuget/maven → zip-family single file,
        // everything else → the copy dir.
        let sha256 = match case.eco {
            "npm" => sha256_hex(&write_member_tgz(&cwd.join(&rel), case.file_key, &patched)),
            "pypi" | "nuget" | "maven" => sha256_hex(&write_stored_zip(
                &cwd.join(&rel),
                &[(case.file_key, &patched)],
            )),
            _ => {
                write_dir_artifact(cwd, &rel, case.file_key, &patched);
                String::new() // dir-shaped: integrity is per-file afterHashes
            }
        };
        if case.eco == "maven" {
            // `vendor_maven` commits the jar's `.sha1` beside it; the
            // repository is `checksumPolicy=fail`, so a stale/missing one
            // makes Maven skip the vendored copy (and vex with it).
            use sha1::{Digest as _, Sha1};
            let jar = std::fs::read(cwd.join(&rel)).unwrap();
            std::fs::write(
                cwd.join(format!("{rel}.sha1")),
                hex::encode(Sha1::digest(&jar)),
            )
            .unwrap();
        }
        let record = make_record(
            case.uuid,
            case.file_key,
            &compute_git_sha256_from_bytes(&patched),
            case.ghsa,
            &["CVE-2026-1000"],
        );
        let wiring = write_matrix_wiring(cwd, case.eco, case.uuid, &rel);
        state.entries.insert(
            case.purl.to_string(),
            detached_matrix_entry(case.eco, case.purl, case.uuid, &rel, sha256, record, wiring),
        );
    }
    let dir = cwd.join(".socket/vendor");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();
    assert!(
        !cwd.join(".socket/manifest.json").exists(),
        "fixture sanity: the matrix is ledger-only (no manifest)"
    );

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:github/acme/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "every vendored ecosystem must attest. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("VEX JSON on stdout");
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        cases.len(),
        "one statement per vendored ecosystem: {doc}"
    );
    for case in &cases {
        let stmt = stmts
            .iter()
            .find(|s| s["vulnerability"]["name"] == case.ghsa)
            .unwrap_or_else(|| panic!("{} ({}) missing from the doc: {doc}", case.ghsa, case.eco));
        assert_eq!(stmt["status"], "not_affected", "{}: {stmt}", case.eco);
        let subs = stmt["products"][0]["subcomponents"].as_array().unwrap();
        assert_eq!(subs[0]["@id"], case.purl, "{}: {stmt}", case.eco);
        assert_eq!(
            stmt["impact_statement"].as_str().unwrap(),
            format!("Patched via Socket patch {} (vendored)", case.uuid),
            "{}: the matrix attestation must carry the (vendored) marker",
            case.eco
        );
    }
}

// ──────────────────────────────────────────────────────────────────────
// 7. live-tree disclosure — a vendored attestation with the INSTALLED tree
// present-but-unpatched must keep the attestation (the committed artifact +
// lock wiring is the product) while warning that the live tree is out of
// sync. Verified against real pnpm projects 2026-08-18: the attestation was
// silently thin-disclosed before this warning existed.
// ──────────────────────────────────────────────────────────────────────

/// Vendored npm entry (detached ledger shape so the crawler-visible
/// installed tree is the only other evidence): the tgz artifact is healthy,
/// `node_modules` holds the UN-patched original. The doc must attest
/// `(vendored)`, exit 0, and the `--json` envelope must carry a
/// `vendored_tree_out_of_sync` warning naming the purl.
#[test]
fn vendored_live_tree_out_of_sync_warns_but_attests() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let purl = "pkg:npm/lodash@4.17.21";
    let uuid = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a";

    let patched = b"patched npm bytes\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
    let sha256 = sha256_hex(&write_member_tgz(
        &cwd.join(&rel),
        "package/index.js",
        patched,
    ));
    let record = make_record(
        uuid,
        "package/index.js",
        &after_hash,
        "GHSA-sync-aaaa",
        &["CVE-2026-10"],
    );
    let wiring = write_matrix_wiring(cwd, "npm", uuid, &rel);
    let mut state = VendorState::new();
    state.entries.insert(
        purl.to_string(),
        detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
    );
    let dir = cwd.join(".socket/vendor");
    std::fs::create_dir_all(&dir).expect("create .socket/vendor");
    std::fs::write(
        dir.join("state.json"),
        serde_json::to_string_pretty(&state).expect("serialize vendor state"),
    )
    .expect("write vendor state.json");

    // Installed tree: present and PRISTINE-UNPATCHED (the drift being
    // disclosed — e.g. a fresh `pnpm install` that bypassed the wiring).
    let nm = cwd.join("node_modules/lodash");
    std::fs::create_dir_all(&nm).expect("create node_modules entry");
    std::fs::write(
        nm.join("package.json"),
        r#"{"name":"lodash","version":"4.17.21"}"#,
    )
    .expect("write package.json");
    std::fs::write(nm.join("index.js"), b"original unpatched bytes\n").expect("write index.js");

    let vex_path = cwd.join("out.vex.json");
    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "an out-of-sync LIVE tree must not block the vendored attestation. stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
    assert_eq!(env["status"], "success", "{env}");
    let warnings = env["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("envelope must carry warnings[]: {env}"));
    let w = warnings
        .iter()
        .find(|w| w["code"] == "vendored_tree_out_of_sync")
        .unwrap_or_else(|| panic!("expected a vendored_tree_out_of_sync warning: {env}"));
    assert!(
        w["detail"].as_str().unwrap().contains(purl),
        "the warning must name the drifted purl: {w}"
    );

    // The doc still attests, with the (vendored) provenance marker intact.
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&vex_path).expect("read emitted VEX doc"))
            .expect("parse emitted VEX doc");
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "{doc}");
    assert_eq!(stmts[0]["status"], "not_affected");
    assert_eq!(
        stmts[0]["impact_statement"].as_str().unwrap(),
        format!("Patched via Socket patch {uuid} (vendored)")
    );

    // Human-mode control: the same drift prints a stderr `Warning:` with
    // the resync advice (the `--json` run above suppresses stderr chrome).
    let human = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(human.status.success());
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stderr.contains("Warning:") && stderr.contains("vendored artifact"),
        "human mode must disclose the out-of-sync tree; got {stderr:?}"
    );

    // Absent-tree control: remove node_modules — the expected post-vendor
    // state — and the warning must disappear while the attestation stays.
    std::fs::remove_dir_all(cwd.join("node_modules")).expect("remove node_modules");
    let absent = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(absent.status.success());
    let env: Value = serde_json::from_slice(&absent.stdout).expect("envelope JSON on stdout");
    assert!(
        env["warnings"].is_null(),
        "an absent installed tree is the expected post-vendor state — no warning: {env}"
    );
}

/// The gem twin (#2076), with no Ruby toolchain: the lock takes rack from
/// the vendored `PATH` section, and the registry copy an earlier
/// `bundle install` put in the project's bundle path is still there,
/// unpatched. Bundler loads the vendored directory, so the patch is
/// attested `(vendored)`, and the leftover copy is disclosed with the
/// remedy that removes it. `vex` must keep seeing that copy: the rule that
/// leaves a registry copy of a `PATH` gem out of the agent-mode lookup
/// (#2560) does not hide it from the vendored statement. That holds for a
/// gem the vendor ledger lists, and for one `vex` attests as vendored from
/// the lock's wiring and a manifest record, with no ledger at all.
#[test]
fn vendored_gem_leftover_registry_copy_is_disclosed_and_the_patch_attested() {
    for ledger in [true, false] {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = tmp.path();
        let purl = "pkg:gem/rack@3.2.6";
        let uuid = "4e4e4e4e-1111-4111-8111-4e4e4e4e4e4e";

        let patched = b"patched gem bytes\n";
        let rel = format!(".socket/vendor/gem/{uuid}/rack-3.2.6");
        write_dir_artifact(cwd, &rel, "lib/rack.rb", patched);
        let record = make_record(
            uuid,
            "lib/rack.rb",
            &compute_git_sha256_from_bytes(patched),
            "GHSA-sync-gemm",
            &["CVE-2026-11"],
        );
        let wiring = write_matrix_wiring(cwd, "gem", uuid, &rel);
        if ledger {
            let mut state = VendorState::new();
            state.entries.insert(
                purl.to_string(),
                detached_matrix_entry("gem", purl, uuid, &rel, String::new(), record, wiring),
            );
            std::fs::write(
                cwd.join(".socket/vendor/state.json"),
                serde_json::to_string_pretty(&state).expect("serialize vendor state"),
            )
            .expect("write vendor state.json");
        } else {
            let mut manifest = PatchManifest::new();
            manifest.patches.insert(purl.to_string(), record);
            write_manifest(cwd, &manifest);
        }

        // The leftover: `bundle install` neither replaces nor removes it.
        let home = cwd.join("vendor/bundle/ruby/3.3.0");
        let leftover = home.join("gems/rack-3.2.6");
        std::fs::create_dir_all(leftover.join("lib")).expect("create the leftover copy");
        std::fs::write(leftover.join("lib/rack.rb"), b"original unpatched bytes\n").unwrap();
        std::fs::create_dir_all(home.join("specifications")).unwrap();
        std::fs::write(home.join("specifications/rack-3.2.6.gemspec"), b"").unwrap();

        let vex_path = cwd.join("out.vex.json");
        let run = || {
            cli()
                .args([
                    "vex",
                    "--cwd",
                    cwd.to_str().unwrap(),
                    "--json",
                    "--offline",
                    "--output",
                    vex_path.to_str().unwrap(),
                    "--product",
                    "pkg:gem/app@1.0.0",
                ])
                .output()
                .expect("invoke vex")
        };
        let out = run();
        let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
        assert!(out.status.success(), "ledger {ledger}: {env}");
        let warning = env["warnings"]
            .as_array()
            .and_then(|warnings| {
                warnings
                    .iter()
                    .find(|w| w["code"] == "vendored_tree_out_of_sync")
            })
            .unwrap_or_else(|| {
                panic!("ledger {ledger}: expected a vendored_tree_out_of_sync warning: {env}")
            });
        // The copy is named by its path, in the platform's spelling: the
        // test goes by the gem dir the path ends in.
        let detail = warning["detail"].as_str().unwrap();
        assert!(
            detail.starts_with(&format!("{purl}: "))
                && detail.contains("rack-3.2.6)")
                && detail.contains("`bundle clean` prunes it"),
            "ledger {ledger}: the leftover copy is named, with the remedy that clears it: \
             {detail}"
        );
        let doc: Value = serde_json::from_str(
            &std::fs::read_to_string(&vex_path).expect("read emitted VEX doc"),
        )
        .expect("parse emitted VEX doc");
        let stmts = doc["statements"].as_array().unwrap();
        assert_eq!(stmts.len(), 1, "ledger {ledger}: {doc}");
        assert_eq!(stmts[0]["status"], "not_affected");
        assert_eq!(
            stmts[0]["impact_statement"].as_str().unwrap(),
            format!("Patched via Socket patch {uuid} (vendored)")
        );

        // With the leftover pruned the warning goes and the attestation
        // stays.
        std::fs::remove_dir_all(cwd.join("vendor")).expect("prune the leftover");
        let out = run();
        let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
        assert!(out.status.success(), "ledger {ledger}: {env}");
        assert!(
            !env["warnings"]
                .as_array()
                .is_some_and(|w| w.iter().any(|w| w["code"] == "vendored_tree_out_of_sync")),
            "ledger {ledger}: {env}"
        );
    }
}

/// REGRESSION (#599, with #635): Bun never prunes `node_modules/.bun`.
/// After the in-place `bun install` that consumes a vendored tarball, the
/// pre-vendor `lodash@4.17.21` registry entry stays on disk, pristine, while
/// the importer and the `.bun/node_modules` hoist link now point at the
/// tarball's entry (`lodash@.socket+vendor+npm+<uuid>+lodash-4.17.21.tgz`,
/// the name real Bun 1.4.2 gives a `file:` tarball). Nothing can load the
/// orphan, so it is no installed copy: no `vendored_tree_out_of_sync`
/// warning, which re-running the install could never clear. Both the
/// project-local store and the global store (`globalStore = true`: every
/// `.bun` entry an absolute link into `<cache>/links/<entry>-<hash>`) are
/// covered, each with a control whose live copy is unpatched and must
/// still warn.
#[cfg(unix)]
#[test]
fn vendored_bun_orphaned_store_entry_is_not_out_of_sync() {
    let purl = "pkg:npm/lodash@4.17.21";
    let uuid = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a";
    let patched = b"patched npm bytes\n";
    let pristine = b"original unpatched bytes\n";
    for (global, live_patched) in [(false, true), (false, false), (true, true), (true, false)] {
        let label = format!("global store {global}, live copy patched {live_patched}");
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = &tmp.path().join("app");
        std::fs::create_dir_all(cwd).unwrap();

        let after_hash = compute_git_sha256_from_bytes(patched);
        let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
        let sha256 = sha256_hex(&write_member_tgz(
            &cwd.join(&rel),
            "package/index.js",
            patched,
        ));
        let record = make_record(
            uuid,
            "package/index.js",
            &after_hash,
            "GHSA-sync-aaaa",
            &["CVE-2026-10"],
        );
        let wiring = write_matrix_wiring(cwd, "npm", uuid, &rel);
        let mut state = VendorState::new();
        state.entries.insert(
            purl.to_string(),
            detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
        );
        std::fs::write(
            cwd.join(".socket/vendor/state.json"),
            serde_json::to_string_pretty(&state).expect("serialize vendor state"),
        )
        .expect("write vendor state.json");

        let store = cwd.join("node_modules/.bun");
        let live_entry = format!("lodash@.socket+vendor+npm+{uuid}+lodash-4.17.21.tgz");
        for (entry, hash, bytes) in [
            ("lodash@4.17.21", "6a490709ba3c5c8f", &pristine[..]),
            (
                live_entry.as_str(),
                "2fdd36c28041169b",
                if live_patched {
                    &patched[..]
                } else {
                    &pristine[..]
                },
            ),
        ] {
            let dir = if global {
                tmp.path().join(format!("bun-cache/links/{entry}-{hash}"))
            } else {
                store.join(entry)
            };
            let pkg = dir.join("node_modules/lodash");
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(
                pkg.join("package.json"),
                r#"{"name":"lodash","version":"4.17.21"}"#,
            )
            .unwrap();
            std::fs::write(pkg.join("index.js"), bytes).unwrap();
            if global {
                std::fs::create_dir_all(&store).unwrap();
                std::os::unix::fs::symlink(&dir, store.join(entry)).unwrap();
            }
        }
        std::fs::create_dir_all(store.join("node_modules")).unwrap();
        std::os::unix::fs::symlink(
            format!("../{live_entry}/node_modules/lodash"),
            store.join("node_modules/lodash"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            format!(".bun/{live_entry}/node_modules/lodash"),
            cwd.join("node_modules/lodash"),
        )
        .unwrap();

        let vex_path = cwd.join("out.vex.json");
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
                "--output",
                vex_path.to_str().unwrap(),
                "--product",
                "pkg:npm/app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
        assert!(out.status.success(), "{label}: {env}");
        assert_eq!(env["status"], "success", "{label}: {env}");
        let out_of_sync = env["warnings"].as_array().is_some_and(|ws| {
            ws.iter().any(|w| {
                w["code"] == "vendored_tree_out_of_sync"
                    && w["detail"].as_str().is_some_and(|d| d.contains(purl))
            })
        });
        assert_eq!(out_of_sync, !live_patched, "{label}: {env}");
    }
}

/// REGRESSION (#2353): pnpm keeps a store entry it no longer uses (pnpm
/// 7 to 11 for up to 7 days, pnpm 12 until `pnpm prune`). After the
/// in-place `pnpm install` that consumes a vendored tarball, the
/// pre-vendor `lodash@4.17.21` registry entry stays in
/// `node_modules/.pnpm`, pristine, while the importer links the tarball's
/// entry (`lodash@file+.socket+vendor+npm+<uuid>+lodash-4.17.21.tgz`, the
/// name real pnpm 10.34.9 and 12.25.1 give it). Nothing can load the
/// orphan, so it is no installed copy: no `vendored_tree_out_of_sync`
/// warning, which re-running the install could never clear. The control's
/// linked copy is unpatched beside a patched entry nothing links, and
/// must still warn.
#[cfg(unix)]
#[test]
fn vendored_pnpm_store_entry_nothing_links_is_not_out_of_sync() {
    let purl = "pkg:npm/lodash@4.17.21";
    let uuid = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a";
    let patched = b"patched npm bytes\n";
    let pristine = b"original unpatched bytes\n";
    for live_patched in [true, false] {
        let label = format!("linked copy patched {live_patched}");
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = &tmp.path().join("app");
        std::fs::create_dir_all(cwd).unwrap();

        let after_hash = compute_git_sha256_from_bytes(patched);
        let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
        let sha256 = sha256_hex(&write_member_tgz(
            &cwd.join(&rel),
            "package/index.js",
            patched,
        ));
        let record = make_record(
            uuid,
            "package/index.js",
            &after_hash,
            "GHSA-sync-aaaa",
            &["CVE-2026-10"],
        );
        let wiring = write_matrix_wiring(cwd, "npm", uuid, &rel);
        let mut state = VendorState::new();
        state.entries.insert(
            purl.to_string(),
            detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
        );
        std::fs::write(
            cwd.join(".socket/vendor/state.json"),
            serde_json::to_string_pretty(&state).expect("serialize vendor state"),
        )
        .expect("write vendor state.json");

        // What a pnpm install records beside the packages (pnpm 12.25.1).
        let nm = cwd.join("node_modules");
        let store = nm.join(".pnpm");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(
            nm.join(".modules.yaml"),
            r#"{"hoistedDependencies":{},"hoistPattern":["*"],"layoutVersion":5,"nodeLinker":"isolated","packageManager":"pnpm@12.25.1","publicHoistPattern":[],"virtualStoreDir":".pnpm"}"#,
        )
        .unwrap();
        std::fs::write(
            store.join("lock.yaml"),
            format!(
                "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      lodash:\n        \
                 specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  \
                 lodash@file:{rel}:\n    resolution: {{integrity: sha512-cGF0Y2hlZA==, \
                 tarball: file:{rel}}}\n    version: 4.17.21\n\nsnapshots:\n\n  \
                 lodash@file:{rel}: {{}}\n"
            ),
        )
        .unwrap();
        let live_entry = format!("lodash@file+.socket+vendor+npm+{uuid}+lodash-4.17.21.tgz");
        let (live_bytes, orphan_bytes) = if live_patched {
            (&patched[..], &pristine[..])
        } else {
            (&pristine[..], &patched[..])
        };
        for (entry, bytes) in [
            ("lodash@4.17.21", orphan_bytes),
            (live_entry.as_str(), live_bytes),
        ] {
            let pkg = store.join(entry).join("node_modules/lodash");
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(
                pkg.join("package.json"),
                r#"{"name":"lodash","version":"4.17.21"}"#,
            )
            .unwrap();
            std::fs::write(pkg.join("index.js"), bytes).unwrap();
        }
        std::os::unix::fs::symlink(
            format!(".pnpm/{live_entry}/node_modules/lodash"),
            nm.join("lodash"),
        )
        .unwrap();

        let vex_path = cwd.join("out.vex.json");
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
                "--output",
                vex_path.to_str().unwrap(),
                "--product",
                "pkg:npm/app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
        assert!(out.status.success(), "{label}: {env}");
        assert_eq!(env["status"], "success", "{label}: {env}");
        let out_of_sync = env["warnings"].as_array().is_some_and(|ws| {
            ws.iter().any(|w| {
                w["code"] == "vendored_tree_out_of_sync"
                    && w["detail"].as_str().is_some_and(|d| d.contains(purl))
            })
        });
        assert_eq!(out_of_sync, !live_patched, "{label}: {env}");
    }
}

/// REGRESSION (#325): the lock rewires the hoisted `lodash@4.17.21` to the
/// vendored tarball, but a parent package also BUNDLES `lodash@4.17.21`
/// (`inBundle: true`). npm unpacks that copy from the parent's tarball, so
/// no rewire reaches it and the build ships it unpatched. `vex` must not
/// attest the purl, from the lock basis (no `node_modules`) or after an
/// install whose hoisted copy is patched and bundled copy is not. The
/// same lock without the bundled copy is the control and still attests.
#[test]
fn vendored_npm_patch_with_an_unpatched_bundled_copy_is_not_attested() {
    let purl = "pkg:npm/lodash@4.17.21";
    let uuid = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a";
    let patched = b"patched npm bytes\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    for (label, bundled, installed) in [
        ("control, lock basis", false, false),
        ("bundled, lock basis", true, false),
        ("bundled, installed", true, true),
    ] {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = tmp.path();
        let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
        let sha256 = sha256_hex(&write_member_tgz(
            &cwd.join(&rel),
            "package/index.js",
            patched,
        ));
        let record = make_record(
            uuid,
            "package/index.js",
            &after_hash,
            "GHSA-bndl-aaaa",
            &["CVE-2026-325"],
        );
        let wiring = write_matrix_wiring(cwd, "npm", uuid, &rel);
        if bundled {
            let lock_path = cwd.join("package-lock.json");
            let mut lock: Value =
                serde_json::from_str(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
            let packages = lock["packages"].as_object_mut().unwrap();
            packages.insert(
                "node_modules/bund".to_string(),
                serde_json::json!({ "version": "1.0.0", "resolved": "file:bund-1.0.0.tgz" }),
            );
            packages.insert(
                "node_modules/bund/node_modules/lodash".to_string(),
                serde_json::json!({
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-T1JJR0lOQUw=",
                    "inBundle": true
                }),
            );
            std::fs::write(&lock_path, lock.to_string()).unwrap();
        }
        let mut state = VendorState::new();
        state.entries.insert(
            purl.to_string(),
            detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
        );
        let dir = cwd.join(".socket/vendor");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .unwrap();
        if installed {
            for (pkg_dir, bytes) in [
                ("node_modules/lodash", &patched[..]),
                (
                    "node_modules/bund/node_modules/lodash",
                    b"original unpatched bytes\n",
                ),
            ] {
                let nm = cwd.join(pkg_dir);
                std::fs::create_dir_all(&nm).unwrap();
                std::fs::write(
                    nm.join("package.json"),
                    r#"{"name":"lodash","version":"4.17.21"}"#,
                )
                .unwrap();
                std::fs::write(nm.join("index.js"), bytes).unwrap();
            }
        }

        let vex_path = cwd.join("out.vex.json");
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
                "--output",
                vex_path.to_str().unwrap(),
                "--product",
                "pkg:npm/app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        let env: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{label}: envelope JSON on stdout ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
        if !bundled {
            assert!(out.status.success(), "{label}: {env}");
            let doc: Value =
                serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
            assert_eq!(
                doc["statements"].as_array().unwrap().len(),
                1,
                "{label}: {doc}"
            );
            continue;
        }
        assert_eq!(out.status.code(), Some(1), "{label}: {env}");
        assert!(
            !vex_path.exists(),
            "{label}: no VEX document may attest the purl: {env}"
        );
        assert!(
            env.to_string()
                .contains("node_modules/bund/node_modules/lodash"),
            "{label}: the envelope names the bundled copy: {env}"
        );
    }
}

/// REGRESSION (#588): the lock rewires the hoisted `lodash@4.17.21` to the
/// vendored tarball, but a workspace member added after vendoring (then
/// `npm install`) put a SECOND `lodash@4.17.21` entry in the same lock
/// that still resolves from the registry. `npm ci` installs that copy
/// unpatched, so `vex` must not attest the purl and `vendor --check` must
/// report the drift (re-running the install cannot heal it). The same lock
/// without the second entry is the control: it attests and checks clean.
#[test]
fn vendored_npm_patch_with_an_unwired_registry_copy_in_the_same_lock() {
    let purl = "pkg:npm/lodash@4.17.21";
    let uuid = "0a0a0a0a-2222-4222-8222-0a0a0a0a0a0a";
    let patched = b"patched npm bytes\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    for (label, second_copy) in [("control", false), ("second registry copy", true)] {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = tmp.path();
        let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
        let sha256 = sha256_hex(&write_member_tgz(
            &cwd.join(&rel),
            "package/index.js",
            patched,
        ));
        let record = make_record(
            uuid,
            "package/index.js",
            &after_hash,
            "GHSA-dupe-aaaa",
            &["CVE-2026-588"],
        );
        let wiring = write_matrix_wiring(cwd, "npm", uuid, &rel);
        if second_copy {
            let lock_path = cwd.join("package-lock.json");
            let mut lock: Value =
                serde_json::from_str(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
            let packages = lock["packages"].as_object_mut().unwrap();
            packages.insert(
                "packages/b".to_string(),
                serde_json::json!({ "name": "b", "version": "1.0.0" }),
            );
            packages.insert(
                "node_modules/b".to_string(),
                serde_json::json!({ "resolved": "packages/b", "link": true }),
            );
            packages.insert(
                "packages/b/node_modules/lodash".to_string(),
                serde_json::json!({
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-T1JJR0lOQUw="
                }),
            );
            std::fs::write(&lock_path, lock.to_string()).unwrap();
        }
        let mut state = VendorState::new();
        state.entries.insert(
            purl.to_string(),
            detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
        );
        let dir = cwd.join(".socket/vendor");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .unwrap();

        let vex_path = cwd.join("out.vex.json");
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
                "--output",
                vex_path.to_str().unwrap(),
                "--product",
                "pkg:npm/app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        let env: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{label}: vex envelope JSON on stdout ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
        let check = cli()
            .args([
                "vendor",
                "--check",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("invoke vendor --check");
        let check_env: Value = serde_json::from_slice(&check.stdout).unwrap_or_else(|e| {
            panic!(
                "{label}: vendor --check envelope JSON on stdout ({e}): {}",
                String::from_utf8_lossy(&check.stdout)
            )
        });
        if !second_copy {
            assert!(out.status.success(), "{label}: {env}");
            let doc: Value =
                serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
            assert_eq!(
                doc["statements"].as_array().unwrap().len(),
                1,
                "{label}: {doc}"
            );
            assert!(check.status.success(), "{label}: {check_env}");
            continue;
        }
        assert_eq!(out.status.code(), Some(1), "{label}: {env}");
        assert!(
            !vex_path.exists(),
            "{label}: no VEX document may attest the purl: {env}"
        );
        assert!(
            env.to_string().contains("packages/b/node_modules/lodash"),
            "{label}: the envelope names the unwired copy: {env}"
        );
        assert_eq!(check.status.code(), Some(1), "{label}: {check_env}");
        let event = &check_env["events"][0];
        assert_eq!(event["errorCode"], "vendor_check_failed", "{check_env}");
        assert!(
            event["reason"]
                .as_str()
                .is_some_and(|r| r.contains("packages/b/node_modules/lodash")
                    && r.contains("re-run `socket-patch vendor`")),
            "{label}: the check names the unwired copy: {check_env}"
        );
    }
}

/// REGRESSION (#879): npm 7-12 `npm install` on a vendored lockfileVersion
/// 2 lock (or shrinkwrap) re-saves the legacy `dependencies` mirror node
/// WITHOUT `resolved` (npm never writes one for a `file:` resolution
/// there) but with the patched `integrity`. npm 6 fails closed on that pin
/// and npm 7+ installs from the still-wired `packages` entry, so `vex`
/// attests and `vendor --check` passes. The same node pinned to the
/// registry tarball's integrity is what npm 6 installs unpatched: both
/// still fail (#432).
#[test]
fn vendored_npm_v2_mirror_without_resolved_keeps_the_patch_wired() {
    let purl = "pkg:npm/lodash@4.17.21";
    let uuid = "0a0a0a0a-8790-4879-8879-0a0a0a0a0a0a";
    let patched = b"patched npm bytes\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    for lock_name in ["package-lock.json", "npm-shrinkwrap.json"] {
        for (label, mirror_pin, wired) in [
            ("patched pin", "sha512-cGF0Y2hlZA==", true),
            ("registry pin", "sha512-T1JJR0lOQUw=", false),
        ] {
            let label = format!("{lock_name} {label}");
            let tmp = tempfile::tempdir().expect("create tempdir");
            let cwd = tmp.path();
            let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
            let sha256 = sha256_hex(&write_member_tgz(
                &cwd.join(&rel),
                "package/index.js",
                patched,
            ));
            let record = make_record(
                uuid,
                "package/index.js",
                &after_hash,
                "GHSA-mirr-aaaa",
                &["CVE-2026-879"],
            );
            let mut wiring = write_matrix_wiring(cwd, "npm", uuid, &rel);
            // What npm 8's `npm install` leaves: lockfileVersion 2 with a
            // `resolved`-less mirror node.
            let written = cwd.join("package-lock.json");
            let mut lock: Value =
                serde_json::from_str(&std::fs::read_to_string(&written).unwrap()).unwrap();
            lock["lockfileVersion"] = serde_json::json!(2);
            lock["dependencies"] = serde_json::json!({
                "lodash": { "version": "4.17.21", "integrity": mirror_pin }
            });
            // The shrinkwrap shape keeps its package-lock.json twin: a
            // shrinkwrap-only project is omitted from VEX on its own (#899).
            std::fs::write(&written, lock.to_string()).unwrap();
            std::fs::write(cwd.join(lock_name), lock.to_string()).unwrap();
            wiring.file = lock_name.to_string();
            let mut state = VendorState::new();
            state.entries.insert(
                purl.to_string(),
                detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
            );
            let dir = cwd.join(".socket/vendor");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("state.json"),
                serde_json::to_string_pretty(&state).unwrap(),
            )
            .unwrap();

            let vex_path = cwd.join("out.vex.json");
            let out = cli()
                .args([
                    "vex",
                    "--cwd",
                    cwd.to_str().unwrap(),
                    "--json",
                    "--output",
                    vex_path.to_str().unwrap(),
                    "--product",
                    "pkg:npm/app@1.0.0",
                ])
                .output()
                .expect("invoke vex");
            let env = String::from_utf8_lossy(&out.stdout).into_owned();
            let check = cli()
                .args([
                    "vendor",
                    "--check",
                    "--cwd",
                    cwd.to_str().unwrap(),
                    "--json",
                ])
                .output()
                .expect("invoke vendor --check");
            let check_env = String::from_utf8_lossy(&check.stdout).into_owned();
            if wired {
                assert!(out.status.success(), "{label}: {env}");
                let doc: Value =
                    serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
                assert_eq!(
                    doc["statements"].as_array().unwrap().len(),
                    1,
                    "{label}: {doc}"
                );
                assert!(check.status.success(), "{label}: {check_env}");
            } else {
                assert_eq!(out.status.code(), Some(1), "{label}: {env}");
                assert!(!vex_path.exists(), "{label}: {env}");
                assert_eq!(check.status.code(), Some(1), "{label}: {check_env}");
            }
        }
    }
}

/// REGRESSION (#753): `lodash@4.17.21` sits beneath a dependency that
/// ships its own npm-shrinkwrap.json (`"hasShrinkwrap": true`), and npm
/// 7–11 install that copy from the dependency's shrinkwrap, ignoring the
/// root lock. Neither a pre-fix lock whose ONLY copy (the nested one) was
/// rewired to the vendored tarball, nor a vendored hoisted copy beside an
/// unpatched nested one, may be attested by `vex`, and `vendor --check`
/// must fail naming the shrinkwrapped copy (re-vendoring cannot reach it,
/// so its generic "wiring missing; re-run vendor" advice would be wrong).
#[test]
fn vendored_npm_patch_with_a_copy_under_a_has_shrinkwrap_dependency() {
    let purl = "pkg:npm/lodash@4.17.21";
    let uuid = "0a0a0a0a-7537-4537-8537-0a0a0a0a0a0a";
    let patched = b"patched npm bytes\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let nested = "node_modules/sw/node_modules/lodash";
    for (label, only_nested_wired) in [
        ("pre-fix lock, only the nested copy wired", true),
        ("hoisted wired, nested registry copy", false),
    ] {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = tmp.path();
        let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
        let sha256 = sha256_hex(&write_member_tgz(
            &cwd.join(&rel),
            "package/index.js",
            patched,
        ));
        let record = make_record(
            uuid,
            "package/index.js",
            &after_hash,
            "GHSA-shrk-aaaa",
            &["CVE-2026-753"],
        );
        let wiring = write_matrix_wiring(cwd, "npm", uuid, &rel);
        let lock_path = cwd.join("package-lock.json");
        let mut lock: Value =
            serde_json::from_str(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
        let packages = lock["packages"].as_object_mut().unwrap();
        let hoisted = packages["node_modules/lodash"].clone();
        packages.insert(
            "node_modules/sw".to_string(),
            serde_json::json!({
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/sw/-/sw-1.0.0.tgz",
                "integrity": "sha512-U1c=",
                "hasShrinkwrap": true
            }),
        );
        if only_nested_wired {
            packages.shift_remove("node_modules/lodash");
            packages.insert(nested.to_string(), hoisted);
        } else {
            packages.insert(
                nested.to_string(),
                serde_json::json!({
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-T1JJR0lOQUw="
                }),
            );
        }
        std::fs::write(&lock_path, lock.to_string()).unwrap();
        let mut state = VendorState::new();
        state.entries.insert(
            purl.to_string(),
            detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
        );
        let dir = cwd.join(".socket/vendor");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .unwrap();

        let vex_path = cwd.join("out.vex.json");
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
                "--output",
                vex_path.to_str().unwrap(),
                "--product",
                "pkg:npm/app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        let env: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{label}: vex envelope JSON on stdout ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
        assert_eq!(out.status.code(), Some(1), "{label}: {env}");
        assert!(
            !vex_path.exists(),
            "{label}: no VEX document may attest the purl: {env}"
        );
        assert!(
            env.to_string().contains(nested),
            "{label}: the envelope names the shrinkwrapped copy: {env}"
        );

        let check = cli()
            .args([
                "vendor",
                "--check",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("invoke vendor --check");
        let check_env: Value = serde_json::from_slice(&check.stdout).unwrap_or_else(|e| {
            panic!(
                "{label}: vendor --check envelope JSON on stdout ({e}): {}",
                String::from_utf8_lossy(&check.stdout)
            )
        });
        assert_eq!(check.status.code(), Some(1), "{label}: {check_env}");
        let event = &check_env["events"][0];
        assert_eq!(event["errorCode"], "vendor_check_failed", "{check_env}");
        assert!(
            event["reason"].as_str().is_some_and(|r| r.contains(nested)
                && r.contains("hasShrinkwrap")
                && !r.contains("re-run `socket-patch vendor`")),
            "{label}: the check names the shrinkwrapped copy: {check_env}"
        );
    }
}

/// REGRESSION (#1600): a Bun project vendors `dep/minimist`'s registry
/// copy while the root depends on minimist by a git, folder or URL /
/// `file:` tarball spec, which bun installs from that spec, unpatched.
/// `vex` attests nothing, and `vendor --check` must fail naming that
/// copy. Before the fix it claimed no lockfile referenced the artifact
/// (bun.lock still does) and prescribed a re-vendor that changes nothing.
#[test]
fn vendored_bun_patch_beside_a_non_registry_copy() {
    let purl = "pkg:npm/minimist@1.2.2";
    let uuid = "0a0a0a0a-1600-4600-8600-0a0a0a0a0a0a";
    let patched = b"patched bun bytes\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    for (label, spec) in [
        ("git", "minimist@github:minimistjs/minimist#c12a808"),
        ("folder", "minimist@file:vend/minimist"),
        ("tarball", "minimist@./minimist-1.2.2.tgz"),
        (
            "url",
            "minimist@https://codeload.github.com/minimistjs/minimist/tar.gz/refs/tags/v1.2.2",
        ),
    ] {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = tmp.path();
        let rel = format!(".socket/vendor/npm/{uuid}/minimist-1.2.2.tgz");
        let sha256 = sha256_hex(&write_member_tgz(
            &cwd.join(&rel),
            "package/index.js",
            patched,
        ));
        let record = make_record(
            uuid,
            "package/index.js",
            &after_hash,
            "GHSA-bun-aaaa",
            &["CVE-2026-1600"],
        );
        std::fs::write(
            cwd.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            cwd.join("bun.lock"),
            format!(
                "{{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {{\n    \"\": {{\n      \
                 \"name\": \"app\",\n    }},\n  }},\n  \"packages\": {{\n    \
                 \"dep\": [\"dep@file:dep\", {{ \"dependencies\": {{ \"minimist\": \"1.2.2\" }} }}],\n    \
                 \"minimist\": [\"{spec}\", {{}}],\n    \
                 \"dep/minimist\": [\"minimist@{rel}\", {{}}, \"sha512-cGF0Y2hlZA==\"],\n  \
                 }}\n}}\n"
            ),
        )
        .unwrap();
        let wiring = WiringRecord {
            file: "bun.lock".to_string(),
            kind: "bun_lock_package".to_string(),
            action: WiringAction::Rewritten,
            key: Some("dep/minimist".to_string()),
            original: None,
            new: None,
        };
        let mut state = VendorState::new();
        state.entries.insert(
            purl.to_string(),
            detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
        );
        let dir = cwd.join(".socket/vendor");
        std::fs::write(
            dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .unwrap();

        let vex_path = cwd.join("out.vex.json");
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
                "--output",
                vex_path.to_str().unwrap(),
                "--product",
                "pkg:npm/app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        let env = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(out.status.code(), Some(1), "{label}: {env}");
        assert!(
            !vex_path.exists(),
            "{label}: no VEX document may attest the purl: {env}"
        );

        let check = cli()
            .args([
                "vendor",
                "--check",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("invoke vendor --check");
        let check_env: Value = serde_json::from_slice(&check.stdout).unwrap_or_else(|e| {
            panic!(
                "{label}: vendor --check envelope JSON on stdout ({e}): {}",
                String::from_utf8_lossy(&check.stdout)
            )
        });
        assert_eq!(check.status.code(), Some(1), "{label}: {check_env}");
        let event = &check_env["events"][0];
        assert_eq!(event["errorCode"], "vendor_check_failed", "{check_env}");
        assert!(
            event["reason"]
                .as_str()
                .is_some_and(|r| r.starts_with("copy unpatched:")
                    && r.contains("\"minimist\"")
                    && !r.contains("re-run `socket-patch vendor`")),
            "{label}: the check names the non-registry copy: {check_env}"
        );
    }
}

// ──────────────────────────────────────────────────────────────────────
// 8. an applied, byte-verified agent-mode patch attests whether or not its
// ecosystem has an install hook (there is no setup-state filter).
// ──────────────────────────────────────────────────────────────────────

/// The ONLY patch is applied + byte-verified in a project with no install
/// hook and no manifest `setup` section: it attests (exit 0, a `verified`
/// event), and the fresh doc replaces a stale one parked at `--output`.
#[test]
fn agent_patch_without_install_hook_attests_and_replaces_stale_doc() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let purl = "pkg:npm/applied-pkg@1.0.0";

    // Applied + verifiable in node_modules; no root package.json (so no
    // install hook anywhere); the manifest carries no setup section.
    let nm = cwd.join("node_modules/applied-pkg");
    std::fs::create_dir_all(&nm).expect("create node_modules entry");
    std::fs::write(
        nm.join("package.json"),
        r#"{"name":"applied-pkg","version":"1.0.0"}"#,
    )
    .expect("write package.json");
    let patched = b"patched npm index";
    let after = compute_git_sha256_from_bytes(patched);
    std::fs::write(nm.join("index.js"), patched).expect("write patched index.js");

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        purl.to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            &after,
            "GHSA-drop-aaaa",
            &["CVE-2026-20"],
        ),
    );
    write_manifest(cwd, &manifest);

    // A previous successful run's doc sits at --output.
    let vex_path = cwd.join("out.vex.json");
    std::fs::write(
        &vex_path,
        r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:uuid:stale","author":"Socket","timestamp":"2020-01-01T00:00:00Z","version":1,"statements":[]}"#,
    )
    .expect("write stale VEX doc");

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "an applied agent-mode patch attests. stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
    assert_eq!(env["status"], "success", "{env}");
    let events = env["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["action"] == "verified" && e["purl"] == purl),
        "expected a verified event for {purl}: {env}"
    );
    assert!(
        !events.iter().any(|e| e["action"] == "skipped"),
        "nothing is omitted: {env}"
    );
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&vex_path).expect("read emitted VEX doc"))
            .expect("parse emitted VEX doc");
    assert_ne!(
        doc["@id"], "urn:uuid:stale",
        "the stale doc is replaced: {doc}"
    );
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "{doc}");
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-drop-aaaa", "{doc}");
}

/// A vendored patch and an applied agent-mode npm patch (no install hook)
/// both attest: exit 0, envelope `success`, a verified event for each.
#[test]
fn agent_patch_alongside_vendored_patch_both_attest() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let vendored_purl = "pkg:cargo/serde@1.0.0";
    let agent_purl = "pkg:npm/applied-pkg@1.0.0";

    let patched = b"patched vendored source\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let rel = write_vendored_dir(cwd, patched);
    write_vendor_state(cwd, vendored_purl, &rel);

    let nm = cwd.join("node_modules/applied-pkg");
    std::fs::create_dir_all(&nm).expect("create node_modules entry");
    std::fs::write(
        nm.join("package.json"),
        r#"{"name":"applied-pkg","version":"1.0.0"}"#,
    )
    .expect("write package.json");
    let npm_patched = b"patched npm index";
    let npm_after = compute_git_sha256_from_bytes(npm_patched);
    std::fs::write(nm.join("index.js"), npm_patched).expect("write patched index.js");

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        vendored_purl.to_string(),
        make_record(
            UUID,
            "src/lib.rs",
            &after_hash,
            "GHSA-keep-aaaa",
            &["CVE-2026-21"],
        ),
    );
    manifest.patches.insert(
        agent_purl.to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            &npm_after,
            "GHSA-drop-bbbb",
            &["CVE-2026-22"],
        ),
    );
    write_manifest(cwd, &manifest);

    let vex_path = cwd.join("out.vex.json");
    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "both patches attest. stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
    assert_eq!(env["status"], "success", "{env}");
    let events = env["events"].as_array().unwrap();
    for purl in [vendored_purl, agent_purl] {
        assert!(
            events
                .iter()
                .any(|e| e["action"] == "verified" && e["purl"] == purl),
            "{purl} must attest: {env}"
        );
    }

    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&vex_path).expect("read emitted VEX doc"))
            .expect("parse emitted VEX doc");
    assert_eq!(doc["statements"].as_array().unwrap().len(), 2, "{doc}");
}

// ──────────────────────────────────────────────────────────────────────
// 9. `--product` / `--output` UX pins (shared vex pipeline; exercised here
// against the vendored fixture)
// ──────────────────────────────────────────────────────────────────────

/// A non-IRI `--product` override is accepted verbatim (help text promises
/// "PURL/identifier") but must warn — envelope `warnings[]` in `--json`
/// mode — since the OpenVEX product @id is spec-typed as an IRI. A PURL
/// override must stay silent.
#[test]
fn product_override_non_iri_warns_in_envelope() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let purl = "pkg:cargo/serde@1.0.0";

    let patched = b"patched vendored source\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let rel = write_vendored_dir(cwd, patched);
    write_vendor_state(cwd, purl, &rel);
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        purl.to_string(),
        make_record(
            UUID,
            "src/lib.rs",
            &after_hash,
            "GHSA-iri-aaaa",
            &["CVE-2026-30"],
        ),
    );
    write_manifest(cwd, &manifest);

    let vex_path = cwd.join("out.vex.json");
    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "internal app name",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "a non-IRI product is a warning, never a hard reject. stdout:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
    let warnings = env["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("expected warnings[]: {env}"));
    assert!(
        warnings.iter().any(|w| w["code"] == "product_not_iri"),
        "non-IRI --product must warn: {env}"
    );
    // Emitted verbatim — the override is honored, only advised against.
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&vex_path).expect("read emitted VEX doc"))
            .expect("parse emitted VEX doc");
    assert_eq!(
        doc["statements"][0]["products"][0]["@id"], "internal app name",
        "{doc}"
    );

    // Control: a PURL override must produce no product warning.
    let ok = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(ok.status.success());
    let env: Value = serde_json::from_slice(&ok.stdout).expect("envelope JSON on stdout");
    assert!(
        env["warnings"]
            .as_array()
            .map(|ws| ws.iter().all(|w| w["code"] != "product_not_iri"))
            .unwrap_or(true),
        "a PURL --product must not warn: {env}"
    );
}

/// `--output` into a nonexistent directory must exit 2 with an error that
/// names the path and the operation — the bare io::Error ("No such file or
/// directory (os error 2)") diagnosed nothing.
#[test]
fn standalone_output_write_failure_names_path_and_exits_2() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let purl = "pkg:cargo/serde@1.0.0";

    let patched = b"patched vendored source\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let rel = write_vendored_dir(cwd, patched);
    write_vendor_state(cwd, purl, &rel);
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        purl.to_string(),
        make_record(
            UUID,
            "src/lib.rs",
            &after_hash,
            "GHSA-wrt-aaaa",
            &["CVE-2026-31"],
        ),
    );
    write_manifest(cwd, &manifest);

    let bad_path = cwd.join("no-such-dir/out.vex.json");
    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--output",
            bad_path.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert_eq!(
        out.status.code(),
        Some(2),
        "write failure is a hard error. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Failed to write VEX document") && stderr.contains("no-such-dir"),
        "the error must name the operation and the path; got {stderr:?}"
    );
}

// ──────────────────────────────────────────────────────────────────────
// 8. wiring liveness + manifest-less lockfile discovery (vendored)
//
// A vendor-ledger entry attests only while some lockfile/config still
// wires its artifact; a lockfile that wires a `.socket/vendor/` artifact
// attests even with NO manifest and NO ledger, provided a patch record
// with the same uuid AND package can be found (ledger, manifest, or the
// patch API) and the committed artifact hashes to it.
// ──────────────────────────────────────────────────────────────────────

/// Envelope `skipped` event for `purl`, or panic with the envelope.
fn skipped_event<'a>(env: &'a Value, purl: &str) -> &'a Value {
    env["events"]
        .as_array()
        .and_then(|events| {
            events
                .iter()
                .find(|e| e["action"] == "skipped" && e["purl"] == purl)
        })
        .unwrap_or_else(|| panic!("expected a skipped event for {purl}: {env}"))
}

/// `vex --json --output` in `cwd` with extra args; returns (exit, envelope).
fn vex_json(cwd: &Path, extra: &[&str]) -> (Option<i32>, Value) {
    let vex_path = cwd.join("out.vex.json");
    let mut args = vec![
        "vex".to_string(),
        "--cwd".to_string(),
        cwd.to_str().unwrap().to_string(),
        "--json".to_string(),
        "--output".to_string(),
        vex_path.to_str().unwrap().to_string(),
        "--product".to_string(),
        "pkg:npm/app@1.0.0".to_string(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let out = cli()
        .env("SOCKET_NO_API_TOKEN", "1")
        .args(&args)
        .output()
        .expect("invoke vex");
    let env: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "envelope JSON on stdout ({e}). stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), env)
}

/// A leftover vendor-ledger entry + artifact whose lockfile wiring was
/// reverted must NOT attest — with or without `--no-verify` (the gate is
/// about wiring, not hashing). Before the liveness gate this attested
/// `(vendored)` from the stale artifact.
#[test]
fn unwired_vendor_ledger_entry_is_not_attested() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let purl = "pkg:cargo/serde@1.0.0";
    let patched = b"patched vendored source\n";
    let rel = write_vendored_dir(cwd, patched);
    write_vendor_state(cwd, purl, &rel);
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        purl.to_string(),
        make_record(
            UUID,
            "src/lib.rs",
            &compute_git_sha256_from_bytes(patched),
            "GHSA-unwr-aaaa",
            &["CVE-2026-20"],
        ),
    );
    write_manifest(cwd, &manifest);
    // The lockfile/config wiring is reverted by hand; the artifact and the
    // ledger entry stay behind.
    std::fs::write(cwd.join("Cargo.toml"), CARGO_MANIFEST_HEAD).unwrap();

    for extra in [&[][..], &["--no-verify"][..]] {
        let (code, env) = vex_json(cwd, extra);
        assert_eq!(code, Some(1), "{extra:?}: nothing may attest: {env}");
        assert_eq!(env["error"]["code"], "no_applicable_patches", "{env}");
        assert_eq!(
            skipped_event(&env, purl)["errorCode"],
            "vendor_unwired",
            "{extra:?}: {env}"
        );
    }
}

/// Current writers embed the patch record in EVERY vendor-ledger entry
/// (not only detached ones), so a NON-detached vendoring whose manifest is
/// gone still attests offline from the ledger + the committed artifact.
#[test]
fn nondetached_entry_with_embedded_record_attests_without_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let purl = "pkg:cargo/serde@1.0.0";
    let patched = b"patched vendored source\n";
    let rel = write_vendored_dir(cwd, patched);
    let record = make_record(
        UUID,
        "src/lib.rs",
        &compute_git_sha256_from_bytes(patched),
        "GHSA-embd-aaaa",
        &["CVE-2026-21"],
    );
    write_detached_vendor_state(cwd, purl, &rel, record);
    // Flip to the non-detached (manifest-owned) shape the writer now emits.
    let state_path = cwd.join(".socket/vendor/state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    state["entries"][purl]
        .as_object_mut()
        .unwrap()
        .remove("detached");
    std::fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    assert!(!cwd.join(".socket/manifest.json").exists());

    let (code, env) = vex_json(cwd, &["--offline"]);
    assert_eq!(code, Some(0), "{env}");
    let verified: Vec<&Value> = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "verified")
        .collect();
    assert_eq!(verified.len(), 1, "{env}");
    assert_eq!(verified[0]["purl"], purl);
    let doc: Value =
        serde_json::from_slice(&std::fs::read(cwd.join("out.vex.json")).unwrap()).unwrap();
    assert_eq!(
        doc["statements"][0]["impact_statement"],
        format!("Patched via Socket patch {UUID} (vendored)")
    );
}

/// A patch-API stand-in serving `GET /patch/view/<uuid>` — the public-proxy
/// route an unauthenticated `vex` fetches a missing record from. The
/// runtime must outlive the CLI invocation.
fn serve_patch_views(
    views: Vec<(String, Value)>,
) -> (tokio::runtime::Runtime, wiremock::MockServer) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async {
        let server = MockServer::start().await;
        for (uuid, body) in views {
            Mock::given(method("GET"))
                .and(path(format!("/patch/view/{uuid}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        server
    });
    (rt, server)
}

/// The patch view the API returns for `uuid` (`record_from_patch_response`'s
/// input shape): one file with its afterHash, one GHSA with a CVE alias.
fn patch_view(uuid: &str, purl: &str, file_key: &str, after_hash: &str, ghsa: &str) -> Value {
    serde_json::json!({
        "uuid": uuid,
        "purl": purl,
        "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT",
        "files": { file_key: { "beforeHash": "a".repeat(64), "afterHash": after_hash } },
        "vulnerabilities": {
            ghsa: { "cves": ["CVE-2026-30"], "summary": "s", "severity": "high", "description": "d" }
        },
        "description": "lockfile-discovered patch",
        "license": "MIT",
        "tier": "free",
    })
}

/// A GitHub-app-style vendored checkout: `package-lock.json` wires lodash to a
/// committed `.socket/vendor/npm/<uuid>/` tarball, and there is NO
/// `.socket/manifest.json` and NO `.socket/vendor/state.json`.
fn lockfile_only_vendored_npm(cwd: &Path, uuid: &str, artifact_bytes: &[u8]) -> String {
    let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
    write_member_tgz(&cwd.join(&rel), "package/index.js", artifact_bytes);
    write_matrix_wiring(cwd, "npm", uuid, &rel);
    assert!(!cwd.join(".socket/manifest.json").exists());
    assert!(!cwd.join(".socket/vendor/state.json").exists());
    rel
}

#[test]
fn lockfile_vendored_ref_attests_without_manifest_or_ledger() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a";
    let purl = "pkg:npm/lodash@4.17.21";
    let patched = b"patched npm bytes\n";
    lockfile_only_vendored_npm(cwd, uuid, patched);

    // Offline: no local record anywhere, and the API is off-limits.
    let (code, env) = vex_json(cwd, &["--offline"]);
    assert_eq!(code, Some(1), "{env}");
    assert_eq!(env["error"]["code"], "no_applicable_patches", "{env}");
    assert_eq!(skipped_event(&env, purl)["errorCode"], "record_unavailable");

    // Online: the record comes from the patch API, the artifact is hashed.
    let (_rt, server) = serve_patch_views(vec![(
        uuid.to_string(),
        patch_view(
            uuid,
            purl,
            "package/index.js",
            &compute_git_sha256_from_bytes(patched),
            "GHSA-lock-vend",
        ),
    )]);
    let (code, env) = vex_json(cwd, &["--proxy-url", &server.uri()]);
    assert_eq!(code, Some(0), "{env}");
    let doc: Value =
        serde_json::from_slice(&std::fs::read(cwd.join("out.vex.json")).unwrap()).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "{doc}");
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-lock-vend");
    assert_eq!(stmts[0]["vulnerability"]["aliases"][0], "CVE-2026-30");
    assert_eq!(stmts[0]["products"][0]["subcomponents"][0]["@id"], purl);
    assert_eq!(
        stmts[0]["impact_statement"],
        format!("Patched via Socket patch {uuid} (vendored)")
    );
    assert!(
        !cwd.join(".socket/manifest.json").exists(),
        "vex never writes the manifest"
    );
}

/// The committed artifact must still hash to the fetched record — a
/// tampered member is omitted even though the wiring and record are fine.
#[test]
fn lockfile_vendored_ref_with_tampered_artifact_is_omitted() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a";
    let purl = "pkg:npm/lodash@4.17.21";
    lockfile_only_vendored_npm(cwd, uuid, b"tampered bytes\n");
    let (_rt, server) = serve_patch_views(vec![(
        uuid.to_string(),
        patch_view(
            uuid,
            purl,
            "package/index.js",
            &compute_git_sha256_from_bytes(b"patched npm bytes\n"),
            "GHSA-lock-tamp",
        ),
    )]);
    let (code, env) = vex_json(cwd, &["--proxy-url", &server.uri()]);
    assert_eq!(code, Some(1), "{env}");
    assert_eq!(
        skipped_event(&env, purl)["errorCode"],
        "vendor_hash_mismatch",
        "{env}"
    );
}

/// The API's record for the wired uuid names ANOTHER package: the lockfile
/// and the record disagree about what was patched → `record_mismatch`,
/// never attested (a hand-edited lock cannot borrow another patch).
#[test]
fn lockfile_vendored_ref_whose_record_names_another_package_is_a_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0a";
    let patched = b"patched npm bytes\n";
    lockfile_only_vendored_npm(cwd, uuid, patched);
    let (_rt, server) = serve_patch_views(vec![(
        uuid.to_string(),
        patch_view(
            uuid,
            "pkg:npm/minimist@1.2.5",
            "package/index.js",
            &compute_git_sha256_from_bytes(patched),
            "GHSA-lock-mism",
        ),
    )]);
    let (code, env) = vex_json(cwd, &["--proxy-url", &server.uri()]);
    assert_eq!(code, Some(1), "{env}");
    assert_eq!(
        skipped_event(&env, "pkg:npm/lodash@4.17.21")["errorCode"],
        "record_mismatch",
        "{env}"
    );
}

/// `repair`'s ledger reconstruction writes entries with
/// `wiring: []` (every ecosystem but gem) and says VEX attests them. With
/// no recorded wiring file, liveness must probe the ecosystem's root locks
/// — here a pnpm lock that still wires the committed tarball — instead of calling the entry
/// `vendor_unwired`. Once that lock is reverted, the entry is unwired.
#[test]
fn reconstructed_ledger_entry_without_wiring_attests_from_the_root_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
    let purl = "pkg:npm/left-pad@1.3.0";
    let patched = b"patched left-pad\n";
    let rel = format!(".socket/vendor/npm/{uuid}/left-pad-1.3.0.tgz");
    write_member_tgz(&cwd.join(&rel), "package/index.js", patched);
    let pnpm_lock = format!(
        "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      left-pad:\n        \
         specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n  left-pad@file:{rel}:\n    \
         resolution: {{integrity: sha512-xyz==, tarball: file:{rel}}}\n    version: 1.3.0\n"
    );
    std::fs::write(cwd.join("pnpm-lock.yaml"), &pnpm_lock).unwrap();
    std::fs::write(
        cwd.join("package.json"),
        format!(r#"{{"name":"app","version":"1.0.0","dependencies":{{"left-pad":"file:{rel}"}}}}"#),
    )
    .unwrap();
    let mut state = VendorState::new();
    state.entries.insert(
        purl.to_string(),
        VendorEntry {
            detached: true,
            record: Some(make_record(
                uuid,
                "package/index.js",
                &compute_git_sha256_from_bytes(patched),
                "GHSA-rbld-aaaa",
                &["CVE-2026-31"],
            )),
            flavor: Some("pnpm".to_string()),
            ..VendorEntry::new(
                "npm".to_string(),
                purl.to_string(),
                uuid.to_string(),
                VendorArtifact {
                    yarn_berry10c0: None,
                    path: rel.clone(),
                    sha256: String::new(),
                    size: None,
                    platform_locked: None,
                    file_inventory: None,
                },
                Vec::new(),
            )
        },
    );
    std::fs::create_dir_all(cwd.join(".socket/vendor")).unwrap();
    std::fs::write(
        cwd.join(".socket/vendor/state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();

    for extra in [&["--offline"][..], &["--offline", "--no-verify"][..]] {
        let (code, env) = vex_json(cwd, extra);
        assert_eq!(code, Some(0), "{extra:?}: {env}");
        let doc: Value =
            serde_json::from_slice(&std::fs::read(cwd.join("out.vex.json")).unwrap()).unwrap();
        let unverified = if extra.contains(&"--no-verify") {
            "; not verified on disk"
        } else {
            ""
        };
        assert_eq!(
            doc["statements"][0]["impact_statement"],
            format!("Patched via Socket patch {uuid} (vendored){unverified}"),
            "{extra:?}: {doc}"
        );
    }

    // The root lock reverted to the registry: now genuinely unwired.
    std::fs::write(
        cwd.join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n\npackages:\n  left-pad@1.3.0:\n    \
         resolution: {integrity: sha512-ORIG==}\n",
    )
    .unwrap();
    let (code, env) = vex_json(cwd, &["--offline", "--no-verify"]);
    assert_eq!(code, Some(1), "{env}");
    assert_eq!(
        skipped_event(&env, purl)["errorCode"],
        "vendor_unwired",
        "{env}"
    );
}

/// A vendor ledger with one detached npm entry for `foo@1.0.0` (record
/// embedded, artifact a tarball holding `patched`) recording `wiring`.
fn write_foo_ledger(cwd: &Path, uuid: &str, patched: &[u8], wiring: &[(&str, &str)]) -> String {
    let purl = "pkg:npm/foo@1.0.0";
    let rel = format!(".socket/vendor/npm/{uuid}/foo-1.0.0.tgz");
    write_member_tgz(&cwd.join(&rel), "package/index.js", patched);
    let mut state = VendorState::new();
    state.entries.insert(
        purl.to_string(),
        VendorEntry {
            detached: true,
            record: Some(make_record(
                uuid,
                "package/index.js",
                &compute_git_sha256_from_bytes(patched),
                "GHSA-stal-aaaa",
                &["CVE-2026-41"],
            )),
            ..VendorEntry::new(
                "npm".to_string(),
                purl.to_string(),
                uuid.to_string(),
                VendorArtifact {
                    yarn_berry10c0: None,
                    path: rel.clone(),
                    sha256: String::new(),
                    size: None,
                    platform_locked: None,
                    file_inventory: None,
                },
                wiring
                    .iter()
                    .map(|(file, kind)| WiringRecord {
                        file: file.to_string(),
                        kind: kind.to_string(),
                        action: WiringAction::Added,
                        key: None,
                        original: None,
                        new: None,
                    })
                    .collect(),
            )
        },
    );
    std::fs::create_dir_all(cwd.join(".socket/vendor")).unwrap();
    std::fs::write(
        cwd.join(".socket/vendor/state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();
    rel
}

/// Every run of `vex` over `cwd` omits `purl` as `vendor_unwired` and
/// writes no document: by default, with `--no-verify`, and with an
/// installed copy present.
fn assert_never_attested(cwd: &Path, purl: &str) {
    for extra in [&["--offline"][..], &["--offline", "--no-verify"][..]] {
        let (code, env) = vex_json(cwd, extra);
        assert_eq!(code, Some(1), "{extra:?}: nothing may attest: {env}");
        assert_eq!(env["error"]["code"], "no_applicable_patches", "{env}");
        assert_eq!(
            skipped_event(&env, purl)["errorCode"],
            "vendor_unwired",
            "{extra:?}: {env}"
        );
        assert!(!cwd.join("out.vex.json").exists(), "{extra:?}: {env}");
    }
}

/// A pnpm project vendored normally (the ledger records the
/// `package.json` `pnpm.overrides` entry and the lock), whose
/// `pnpm-lock.yaml` a merge then reverted to the registry resolution while
/// the override stayed in `package.json`. The lock is what `pnpm install
/// --frozen-lockfile` consumes, and it resolves the package from the
/// registry: the leftover override text must not keep the entry attested,
/// with or without an (unpatched) installed copy.
#[test]
fn reverted_pnpm_lock_is_not_attested_from_a_leftover_override() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "55555555-5555-4555-8555-555555555555";
    let purl = "pkg:npm/foo@1.0.0";
    let rel = write_foo_ledger(
        cwd,
        uuid,
        b"patched foo\n",
        &[("package.json", "override"), ("pnpm-lock.yaml", "lock")],
    );
    std::fs::write(
        cwd.join("package.json"),
        format!(
            r#"{{"name":"app","version":"0.1.0","dependencies":{{"foo":"1.0.0"}},"pnpm":{{"overrides":{{"foo@1.0.0":"file:{rel}"}}}}}}"#
        ),
    )
    .unwrap();
    std::fs::write(
        cwd.join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  \
         excludeLinksFromLockfile: false\n\nimporters:\n\n  .:\n    dependencies:\n      foo:\n        \
         specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  foo@1.0.0:\n    \
         resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n\n\
         snapshots:\n\n  foo@1.0.0: {}\n",
    )
    .unwrap();
    assert_never_attested(cwd, purl);

    // The registry bytes the lock installs, unpatched.
    let installed = cwd.join("node_modules/foo");
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::write(
        installed.join("package.json"),
        r#"{"name":"foo","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(installed.join("index.js"), b"original foo\n").unwrap();
    assert_never_attested(cwd, purl);
}

/// The vendor ledger is committed, tamper-able data. An entry whose
/// `wiring` names an arbitrary project file that merely spells the vendored
/// dir is not live while `package-lock.json` resolves the package from the
/// registry.
#[test]
fn ledger_named_file_is_no_vendored_wiring() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "44444444-4444-4444-8444-444444444444";
    let purl = "pkg:npm/foo@1.0.0";
    let rel = write_foo_ledger(cwd, uuid, b"patched foo\n", &[("docs/notes.txt", "lock")]);
    std::fs::create_dir_all(cwd.join("docs")).unwrap();
    std::fs::write(
        cwd.join("docs/notes.txt"),
        format!("see {rel} for the patch\n"),
    )
    .unwrap();
    std::fs::write(
        cwd.join("package.json"),
        r#"{"name":"app","version":"0.1.0","dependencies":{"foo":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        cwd.join("package-lock.json"),
        r#"{"name":"app","version":"0.1.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"0.1.0","dependencies":{"foo":"1.0.0"}},"node_modules/foo":{"version":"1.0.0","resolved":"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}"#,
    )
    .unwrap();
    assert_never_attested(cwd, purl);
}

/// `vex` over `cwd` omits `purl` as `vex_lock_not_read` and writes no
/// document, with and without `--no-verify`.
fn assert_lock_not_read(cwd: &Path, purl: &str) {
    for extra in [&["--offline"][..], &["--offline", "--no-verify"][..]] {
        let _ = std::fs::remove_file(cwd.join("out.vex.json"));
        let (code, env) = vex_json(cwd, extra);
        assert_eq!(code, Some(1), "{extra:?}: nothing may attest: {env}");
        assert_eq!(
            skipped_event(&env, purl)["errorCode"],
            "vex_lock_not_read",
            "{extra:?}: {env}"
        );
        assert!(!cwd.join("out.vex.json").exists(), "{extra:?}: {env}");
    }
}

/// `vex` over `cwd` attests `purl` from its committed artifact.
fn assert_vendored_attested(cwd: &Path, purl: &str, what: &str) {
    let _ = std::fs::remove_file(cwd.join("out.vex.json"));
    let (code, env) = vex_json(cwd, &["--offline"]);
    assert_eq!(code, Some(0), "{what}: {env}");
    let doc = std::fs::read_to_string(cwd.join("out.vex.json")).unwrap();
    assert!(
        doc.contains(purl) && doc.contains("not_affected"),
        "{what}: {doc}"
    );
}

/// A vendored pin in a `package-lock.json` beside a project `.npmrc` with
/// `package-lock=false`: `npm install` ignores the lock and installs the
/// registry release (real npm 11.19.1; only `npm ci` reads the lock), so
/// the committed artifact is not what a build is known to consume. The
/// same lock without the setting attests.
#[test]
fn vendored_pin_in_a_lock_npm_install_ignores_is_not_attested() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "55555555-5555-4555-8555-555555555555";
    let purl = "pkg:npm/foo@1.0.0";
    let rel = write_foo_ledger(
        cwd,
        uuid,
        b"patched foo\n",
        &[("package-lock.json", "lock")],
    );
    std::fs::write(
        cwd.join("package.json"),
        r#"{"name":"app","version":"0.1.0","dependencies":{"foo":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        cwd.join("package-lock.json"),
        format!(
            r#"{{"name":"app","version":"0.1.0","lockfileVersion":3,"requires":true,"packages":{{"":{{"name":"app","version":"0.1.0","dependencies":{{"foo":"1.0.0"}}}},"node_modules/foo":{{"version":"1.0.0","resolved":"file:{rel}","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}}}}"#
        ),
    )
    .unwrap();
    assert_vendored_attested(cwd, purl, "the lock is read");

    std::fs::write(cwd.join(".npmrc"), "package-lock=false\n").unwrap();
    assert_lock_not_read(cwd, purl);
    // The registry bytes `npm install` leaves behind change nothing.
    let installed = cwd.join("node_modules/foo");
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::write(
        installed.join("package.json"),
        r#"{"name":"foo","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(installed.join("index.js"), b"original foo\n").unwrap();
    assert_lock_not_read(cwd, purl);
}

/// REGRESSION (#2403): with pnpm's lock off the vendored override has to
/// be in the map the project's pnpm release reads. Real pnpm, `.npmrc`
/// `lockfile=false`, the override in `pnpm-workspace.yaml` alone: 10.4.1
/// and 10.5.0 install the registry release and exit 0, 10.5.1 and 10.28.0
/// install the artifact, and 10.28.0 installs the registry release once
/// `package.json` declares an override of its own; a tree 10.28.0
/// installed whose pin moves to 10.4.1 gets the registry release at the
/// next install. `vex` read every pnpm 10 as reading either file and
/// attested the registry rows.
#[test]
fn vendored_pnpm_pin_with_the_lock_off_needs_the_override_its_release_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "55555555-5555-4555-8555-555555555555";
    let purl = "pkg:npm/foo@1.0.0";
    let rel = write_foo_ledger(
        cwd,
        uuid,
        b"patched foo\n",
        &[
            ("pnpm-workspace.yaml", "override"),
            ("pnpm-lock.yaml", "lock"),
        ],
    );
    let manifest = |pnpm: &str, own: &str| {
        std::fs::write(
            cwd.join("package.json"),
            format!(
                r#"{{"name":"app","version":"0.1.0","packageManager":"pnpm@{pnpm}","dependencies":{{"foo":"1.0.0"}}{own}}}"#
            ),
        )
        .unwrap();
    };
    std::fs::write(
        cwd.join("pnpm-lock.yaml"),
        format!(
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  \
             excludeLinksFromLockfile: false\n\noverrides:\n  foo@1.0.0: file:{rel}\n\n\
             importers:\n\n  .:\n    dependencies:\n      foo:\n        \
             specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  foo@file:{rel}:\n    \
             resolution: {{integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==, tarball: file:{rel}}}\n    \
             version: 1.0.0\n\nsnapshots:\n\n  foo@file:{rel}: {{}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        cwd.join("pnpm-workspace.yaml"),
        format!("packages:\n  - '.'\noverrides:\n  foo@1.0.0: file:{rel}\n"),
    )
    .unwrap();
    std::fs::write(cwd.join(".npmrc"), "lockfile=false\n").unwrap();
    let not_read_because = |what: &str| {
        assert_lock_not_read(cwd, purl);
        let (_, env) = vex_json(cwd, &["--offline"]);
        assert!(env.to_string().contains(what), "{what}: {env}");
    };

    // The releases that read the workspace file.
    for pnpm in ["10.5.1", "10.28.0"] {
        manifest(pnpm, "");
        assert_vendored_attested(cwd, purl, pnpm);
    }
    // The ones that read package.json alone.
    for pnpm in ["10.4.1", "10.5.0"] {
        manifest(pnpm, "");
        not_read_because(&format!(
            "(pnpm@{pnpm} (package.json packageManager) reads overrides from package.json alone)"
        ));
    }
    // package.json's own overrides replace the workspace file's.
    for own in [
        r#","pnpm":{"overrides":{"is-number":"7.0.0"}}"#,
        r#","resolutions":{"is-number":"7.0.0"}"#,
    ] {
        manifest("10.28.0", own);
        not_read_because(
            "(pnpm@10.28.0 (package.json packageManager) reads package.json's overrides when it \
             declares any (`pnpm.overrides` or `resolutions`), and pnpm-workspace.yaml \
             `overrides` when it declares none)",
        );
    }
    // Declared where that pnpm reads it, it attests again.
    manifest(
        "10.28.0",
        &format!(r#","pnpm":{{"overrides":{{"is-number":"7.0.0","foo@1.0.0":"file:{rel}"}}}}"#),
    );
    assert_vendored_attested(cwd, purl, "package.json declares it beside its own");

    // A tree pnpm 10.28.0 installed, whose pin then moves to 10.4.1: the
    // next install switches to the pinned release, which reads
    // package.json alone (real pnpm: it installs the registry release).
    std::fs::create_dir_all(cwd.join("node_modules")).unwrap();
    std::fs::write(
        cwd.join("node_modules/.modules.yaml"),
        r#"{"packageManager":"pnpm@10.28.0"}"#,
    )
    .unwrap();
    manifest("10.28.0", "");
    assert_vendored_attested(cwd, purl, "the record and the pin agree");
    manifest("10.4.1", "");
    not_read_because(
        "pnpm@10.4.1 (package.json packageManager) reads overrides from package.json alone",
    );
}

/// A vendored pnpm lock entry with pnpm's lock turned off
/// (`lockfile=false` in `.npmrc`): pnpm resolves without the lock, so the
/// artifact installs only through an override (real pnpm 10.34.1: the
/// registry release without one, the artifact with one). No override
/// routes the package: not attested. The `pnpm.overrides` entry vendoring
/// writes: attested.
#[test]
fn vendored_pnpm_pin_with_the_lock_off_needs_its_override() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "55555555-5555-4555-8555-555555555555";
    let purl = "pkg:npm/foo@1.0.0";
    let rel = write_foo_ledger(
        cwd,
        uuid,
        b"patched foo\n",
        &[("package.json", "override"), ("pnpm-lock.yaml", "lock")],
    );
    let manifest = |overrides: &str| {
        format!(r#"{{"name":"app","version":"0.1.0","dependencies":{{"foo":"1.0.0"}}{overrides}}}"#)
    };
    std::fs::write(cwd.join("package.json"), manifest("")).unwrap();
    std::fs::write(
        cwd.join("pnpm-lock.yaml"),
        format!(
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  \
             excludeLinksFromLockfile: false\n\nimporters:\n\n  .:\n    dependencies:\n      foo:\n        \
             specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  foo@file:{rel}:\n    \
             resolution: {{integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==, tarball: file:{rel}}}\n    \
             version: 1.0.0\n\nsnapshots:\n\n  foo@file:{rel}: {{}}\n"
        ),
    )
    .unwrap();
    assert_vendored_attested(cwd, purl, "the lock is read");

    std::fs::write(cwd.join(".npmrc"), "lockfile=false\n").unwrap();
    assert_lock_not_read(cwd, purl);

    std::fs::write(
        cwd.join("package.json"),
        manifest(&format!(
            r#","pnpm":{{"overrides":{{"foo@1.0.0":"file:{rel}"}}}}"#
        )),
    )
    .unwrap();
    assert_vendored_attested(cwd, purl, "the override routes it without a lock");
}

/// pnpm 11.0.0 to 11.0.2 write the lock entry of a `file:` tarball without
/// its `tarball` when they rewrite the lock (measured 2026-12-01 against
/// real pnpm: 11.0.2 drops it, 11.0.3 keeps it). The lock still names the
/// artifact in its key, its importer and its override, but a frozen install
/// of it from an empty store asks the registry for the release and fails on
/// the vendored integrity. So the lock wires nothing an install is sure to
/// consume: `vex` does not attest the patch, and `vendor --check` fails the
/// entry, naming the lock that still names the artifact instead of saying
/// that no lockfile does. The same lock with the tarball attests and
/// verifies (the control).
#[test]
fn pnpm_lock_entry_rewritten_without_its_tarball_is_not_attested() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let uuid = "55555555-5555-4555-8555-555555555555";
    let purl = "pkg:npm/foo@1.0.0";
    let rel = write_foo_ledger(
        cwd,
        uuid,
        b"patched foo\n",
        &[("package.json", "override"), ("pnpm-lock.yaml", "lock")],
    );
    std::fs::write(
        cwd.join("package.json"),
        format!(
            r#"{{"name":"app","version":"0.1.0","dependencies":{{"foo":"1.0.0"}},"pnpm":{{"overrides":{{"foo@1.0.0":"file:{rel}"}}}}}}"#
        ),
    )
    .unwrap();
    std::fs::write(
        cwd.join("pnpm-workspace.yaml"),
        format!("packages:\n  - '.'\noverrides:\n  foo@1.0.0: file:{rel}\n"),
    )
    .unwrap();
    // The lock as pnpm writes it for the override, with and without the
    // tarball of the entry.
    let lock = |tarball: &str| {
        format!(
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  \
             excludeLinksFromLockfile: false\n\noverrides:\n  foo@1.0.0: file:{rel}\n\n\
             importers:\n\n  .:\n    dependencies:\n      foo:\n        \
             specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  \
             foo@file:{rel}:\n    \
             resolution: {{integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=={tarball}}}\n    \
             version: 1.0.0\n\nsnapshots:\n\n  foo@file:{rel}: {{}}\n"
        )
    };
    let check = || {
        let out = cli()
            .args(["vendor", "--check", "--cwd", cwd.to_str().unwrap()])
            .output()
            .expect("invoke vendor --check");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), said)
    };

    std::fs::write(
        cwd.join("pnpm-lock.yaml"),
        lock(&format!(", tarball: file:{rel}")),
    )
    .unwrap();
    assert_vendored_attested(cwd, purl, "the entry records its tarball");
    let (code, said) = check();
    assert_eq!(code, Some(0), "the wiring is intact: {said}");

    std::fs::write(cwd.join("pnpm-lock.yaml"), lock("")).unwrap();
    assert_never_attested(cwd, purl);
    let (code, said) = check();
    assert_eq!(code, Some(1), "{said}");
    for part in [
        "wiring incomplete: pnpm-lock.yaml: packages entry",
        uuid,
        "records no tarball for it",
        "pnpm 11.0.3 and later keep the tarball",
        "ERR_PNPM_TARBALL_INTEGRITY",
        "socket-patch scan --mode vendored",
    ] {
        assert!(said.contains(part), "{part:?} is missing: {said}");
    }
    assert!(
        !said.contains("wiring missing") && !said.contains("gets the unpatched package"),
        "{said}"
    );

    // A lock that pnpm resolved from the registry again and that keeps only
    // the override line is another state: no pnpm release is to blame, and
    // the message must not name one.
    std::fs::write(
        cwd.join("pnpm-lock.yaml"),
        format!(
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  \
             excludeLinksFromLockfile: false\n\noverrides:\n  foo@1.0.0: file:{rel}\n\n\
             importers:\n\n  .:\n    dependencies:\n      foo:\n        specifier: 1.0.0\n        \
             version: 1.0.0\n\npackages:\n\n  foo@1.0.0:\n    \
             resolution: {{integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}}\n\n\
             snapshots:\n\n  foo@1.0.0: {{}}\n"
        ),
    )
    .unwrap();
    let (code, said) = check();
    assert_eq!(code, Some(1), "{said}");
    assert!(
        !said.contains("11.0."),
        "no pnpm release caused this: {said}"
    );
}

/// REVIEW (#1033, audit B04): a pnpm lock that also holds a package with
/// `bundledDependencies` naming the vendored package (or `true`, bundling
/// every dependency) ships a copy pnpm unpacks from that package's own
/// tarball, which no wiring reaches and whose version the lock does not
/// record. `vex` must not attest the purl (`vex_pnpm_bundled_copy`), but
/// the wiring itself is intact and no re-vendor could clear the bundled
/// copy, so `vendor --check` must still verify the entry. Without the
/// bundling package both attest and verify (the control).
#[test]
fn pnpm_bundled_copy_blocks_vex_but_not_vendor_check() {
    let uuid = "7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
    let purl = "pkg:npm/left-pad@1.3.0";
    let patched = b"patched left-pad\n";
    for (label, bundling) in [
        ("control", ""),
        (
            "bundledDependencies: true",
            "  host-pkg@1.0.0:\n    resolution: {integrity: sha512-HOST==}\n    \
             bundledDependencies: true\n",
        ),
        (
            "bundledDependencies list",
            "  host-pkg@1.0.0:\n    resolution: {integrity: sha512-HOST==}\n    \
             bundledDependencies:\n      - left-pad\n",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let rel = format!(".socket/vendor/npm/{uuid}/left-pad-1.3.0.tgz");
        let sha256 = sha256_hex(&write_member_tgz(
            &cwd.join(&rel),
            "package/index.js",
            patched,
        ));
        std::fs::write(
            cwd.join("pnpm-lock.yaml"),
            format!(
                "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      \
                 left-pad:\n        specifier: file:{rel}\n        version: file:{rel}\n\n\
                 packages:\n  left-pad@file:{rel}:\n    resolution: {{integrity: sha512-xyz==, \
                 tarball: file:{rel}}}\n    version: 1.3.0\n{bundling}"
            ),
        )
        .unwrap();
        std::fs::write(
            cwd.join("package.json"),
            format!(
                r#"{{"name":"app","version":"1.0.0","dependencies":{{"left-pad":"file:{rel}"}}}}"#
            ),
        )
        .unwrap();
        let mut state = VendorState::new();
        state.entries.insert(
            purl.to_string(),
            VendorEntry {
                detached: true,
                record: Some(make_record(
                    uuid,
                    "package/index.js",
                    &compute_git_sha256_from_bytes(patched),
                    "GHSA-bndl-aaaa",
                    &["CVE-2026-1033"],
                )),
                flavor: Some("pnpm".to_string()),
                ..VendorEntry::new(
                    "npm".to_string(),
                    purl.to_string(),
                    uuid.to_string(),
                    VendorArtifact {
                        yarn_berry10c0: None,
                        path: rel.clone(),
                        sha256,
                        size: None,
                        platform_locked: None,
                        file_inventory: None,
                    },
                    Vec::new(),
                )
            },
        );
        std::fs::create_dir_all(cwd.join(".socket/vendor")).unwrap();
        std::fs::write(
            cwd.join(".socket/vendor/state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .unwrap();

        let check = cli()
            .args([
                "vendor",
                "--check",
                "--cwd",
                cwd.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("invoke vendor --check");
        let check_env: Value = serde_json::from_slice(&check.stdout).unwrap_or_else(|e| {
            panic!(
                "{label}: vendor --check envelope JSON on stdout ({e}): {}",
                String::from_utf8_lossy(&check.stdout)
            )
        });
        assert!(
            check.status.success(),
            "{label}: the wiring is intact: {check_env}"
        );

        let (code, env) = vex_json(cwd, &["--offline"]);
        if bundling.is_empty() {
            assert_eq!(code, Some(0), "{label}: {env}");
            continue;
        }
        assert_eq!(code, Some(1), "{label}: {env}");
        assert!(
            !cwd.join("out.vex.json").exists(),
            "{label}: no document may attest the purl: {env}"
        );
        let event = skipped_event(&env, purl);
        assert_eq!(
            event["errorCode"], "vex_pnpm_bundled_copy",
            "{label}: {env}"
        );
        assert!(
            env.to_string().contains("host-pkg@1.0.0"),
            "{label}: the run names the bundling entry: {env}"
        );
    }
}

// ──────────────────────────────────────────────────────────────────────
// 9. Core discover rule 11: a vendor ledger entry whose artifact the
// lockfiles still MENTION, but only in a shape the package manager does not
// consume, is dead — the ledger fallback never re-derives "live" from the
// raw text the extractor already rejected.
// ──────────────────────────────────────────────────────────────────────

/// A detached ledger entry (embedded record) for `purl` → `rel`, recording
/// `wiring_files` as its edited wiring.
fn write_rejection_ledger(
    cwd: &Path,
    eco: &str,
    purl: &str,
    uuid: &str,
    rel: &str,
    record: PatchRecord,
    wiring_files: &[&str],
) {
    let wiring = wiring_files
        .iter()
        .map(|file| WiringRecord {
            file: file.to_string(),
            kind: format!("{eco}_wiring"),
            action: WiringAction::Rewritten,
            key: None,
            original: None,
            new: None,
        })
        .collect();
    let mut state = VendorState::new();
    state.entries.insert(
        purl.to_string(),
        VendorEntry {
            wiring,
            ..detached_matrix_entry(
                eco,
                purl,
                uuid,
                rel,
                String::new(),
                record,
                WiringRecord {
                    file: String::new(),
                    kind: String::new(),
                    action: WiringAction::Rewritten,
                    key: None,
                    original: None,
                    new: None,
                },
            )
        },
    );
    std::fs::create_dir_all(cwd.join(".socket/vendor")).unwrap();
    std::fs::write(
        cwd.join(".socket/vendor/state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();
}

/// Every case: the committed artifact verifies and the ledger records its
/// wiring files — but in the STALE shape the only wiring left is one the
/// extractor rejects with a diagnostic, so the entry must be
/// `vendor_unwired` with AND without `--no-verify` (before rule 11 the
/// fallback found the artifact path in the same file and attested
/// `(vendored)`); the LIVE twin restores the consumed wiring and attests,
/// proving the ledger, record and artifact are sound.
///
/// * yarn berry: the `file:` lock entry has no `package.json`
///   `resolutions` mapping — orphaned, yarn installs the registry package;
/// * cargo: `[patch.crates-io]` points at the copy, but `Cargo.lock`
///   builds the crate from crates.io (an unused patch).
#[test]
fn rejected_vendored_wiring_never_keeps_a_vendor_ledger_alive() {
    let berry_uuid = "1b1b1b1b-2222-4333-8444-1b1b1b1b1b1b";
    let berry_rel = format!(".socket/vendor/npm/{berry_uuid}/left-pad-1.3.0.tgz");
    let locator = "app%40workspace%3A.";
    let berry_lock = format!(
        "# This file is generated by running \"yarn install\" inside your project.\n\
         # Manual changes might be lost - proceed with caution!\n\n__metadata:\n  version: 8\n  \
         cacheKey: 10c0\n\n\"left-pad@file:./{berry_rel}::locator={locator}\":\n  version: 1.3.0\n  \
         resolution: \"left-pad@file:./{berry_rel}#./{berry_rel}::hash=39ea9b&locator={locator}\"\n  \
         checksum: 10c0/{}\n  languageName: node\n  linkType: hard\n\n\"app@workspace:.\":\n  \
         version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  languageName: unknown\n  \
         linkType: soft\n",
        "7".repeat(128)
    );
    let package_json = |resolutions: Value| {
        serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "left-pad": "1.3.0" },
            "resolutions": resolutions,
        })
        .to_string()
    };

    let cargo_uuid = "2c2c2c2c-2222-4333-8444-2c2c2c2c2c2c";
    let cargo_rel = format!(".socket/vendor/cargo/{cargo_uuid}/serde-1.0.0");
    let cargo_lock = |source: &str| {
        format!(
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n{source}"
        )
    };
    let crates_io = format!(
        "source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
        "d".repeat(64)
    );

    struct Case {
        name: &'static str,
        eco: &'static str,
        purl: &'static str,
        uuid: &'static str,
        rel: String,
        member: &'static str,
        wiring: Vec<&'static str>,
        stale: Vec<(&'static str, String)>,
        live: Vec<(&'static str, String)>,
    }
    let cases = [
        Case {
            name: "yarn berry entry without a resolutions mapping",
            eco: "npm",
            purl: "pkg:npm/left-pad@1.3.0",
            uuid: berry_uuid,
            rel: berry_rel.clone(),
            member: "package/index.js",
            wiring: vec!["yarn.lock", "package.json"],
            stale: vec![
                ("yarn.lock", berry_lock.clone()),
                ("package.json", package_json(serde_json::json!({}))),
            ],
            live: vec![
                ("yarn.lock", berry_lock.clone()),
                (
                    "package.json",
                    package_json(serde_json::json!({ "left-pad": format!("file:./{berry_rel}") })),
                ),
            ],
        },
        Case {
            name: "cargo [patch] the lock does not build",
            eco: "cargo",
            purl: "pkg:cargo/serde@1.0.0",
            uuid: cargo_uuid,
            rel: cargo_rel.clone(),
            member: "src/lib.rs",
            wiring: vec!["Cargo.toml", "Cargo.lock"],
            stale: vec![
                (
                    "Cargo.toml",
                    format!(
                        "{CARGO_MANIFEST_HEAD}[patch.crates-io]\nserde = {{ path = \"{cargo_rel}\" }}\n"
                    ),
                ),
                ("Cargo.lock", cargo_lock(&crates_io)),
            ],
            live: vec![
                (
                    "Cargo.toml",
                    format!(
                        "{CARGO_MANIFEST_HEAD}[patch.crates-io]\nserde = {{ path = \"{cargo_rel}\" }}\n"
                    ),
                ),
                ("Cargo.lock", cargo_lock("")),
            ],
        },
    ];

    for case in cases {
        let patched = format!("patched {}\n", case.name).into_bytes();
        let record = make_record(
            case.uuid,
            case.member,
            &compute_git_sha256_from_bytes(&patched),
            "GHSA-rjct-vend",
            &["CVE-2026-50"],
        );
        for (live, files) in [(false, &case.stale), (true, &case.live)] {
            let tmp = tempfile::tempdir().unwrap();
            let cwd = tmp.path();
            if case.eco == "npm" {
                write_member_tgz(&cwd.join(&case.rel), case.member, &patched);
            } else {
                write_dir_artifact(cwd, &case.rel, case.member, &patched);
            }
            for (file, text) in files {
                let path = cwd.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            write_rejection_ledger(
                cwd,
                case.eco,
                case.purl,
                case.uuid,
                &case.rel,
                record.clone(),
                &case.wiring,
            );
            for extra in [&["--offline"][..], &["--offline", "--no-verify"][..]] {
                let (code, env) = vex_json(cwd, extra);
                if live {
                    assert_eq!(code, Some(0), "{} (live) {extra:?}: {env}", case.name);
                } else {
                    assert_eq!(code, Some(1), "{} {extra:?}: {env}", case.name);
                    assert_eq!(env["error"]["code"], "no_applicable_patches", "{env}");
                    assert_eq!(
                        skipped_event(&env, case.purl)["errorCode"],
                        "vendor_unwired",
                        "{} {extra:?}: {env}",
                        case.name
                    );
                    assert!(
                        env["warnings"]
                            .as_array()
                            .is_some_and(|w| w.iter().any(|w| w["code"] == "patched_ref_invalid")),
                        "{}: the extractor's rejection must surface as a warning: {env}",
                        case.name
                    );
                }
            }
        }
    }
}

#[path = "vlt_hosted_common/mod.rs"]
mod vlt_hosted_common;
#[path = "vlt_hosted_common/vendored.rs"]
mod vlt_vendored;

/// `vex` over a vlt directory artifact: attested `(vendored)` with nothing
/// installed, from the ledger's inventory; a tampered committed member is
/// omitted with `vendor_hash_mismatch`.
#[test]
fn vex_attests_a_vlt_vendored_dir_and_omits_a_tampered_one() {
    use vlt_hosted_common as hosted;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    vlt_vendored::vendored_project(root, true);
    std::fs::remove_dir_all(root.join("node_modules")).unwrap();
    let out = root.join("vex.json");
    let cwd = root.to_str().unwrap().to_string();
    let out_s = out.to_str().unwrap().to_string();
    let (code, v, stderr) = hosted::run_json(
        root,
        &[
            "vex",
            "--offline",
            "--product",
            "pkg:npm/app@1.0.0",
            "--cwd",
            &cwd,
            "--output",
            &out_s,
        ],
        &[],
    );
    assert_eq!(code, 0, "{v:#}\n{stderr}");
    let doc = std::fs::read_to_string(&out).unwrap();
    assert!(
        doc.contains(hosted::PURL) && doc.contains("(vendored)"),
        "{doc}"
    );

    std::fs::write(
        root.join(vlt_vendored::rel()).join("index.js"),
        "tampered\n",
    )
    .unwrap();
    let _ = std::fs::remove_file(&out);
    let (code, v, _) = hosted::run_json(
        root,
        &[
            "vex",
            "--offline",
            "--product",
            "pkg:npm/app@1.0.0",
            "--cwd",
            &cwd,
            "--output",
            &out_s,
        ],
        &[],
    );
    assert_ne!(code, 0, "{v:#}");
    assert!(v.to_string().contains("vendor_hash_mismatch"), "{v:#}");
    assert!(
        !hosted::vex_attests(&out),
        "a tampered dir is never attested"
    );
}

/// REGRESSION (#493): the vendored out-of-sync disclosure for a yarn
/// classic project installed with `.yarnrc` `--modules-folder deps`. The
/// crawler never looked in `deps/`, so the drifted live tree went
/// unreported (the attestation itself stands, from the committed
/// artifact, as in [`vendored_live_tree_out_of_sync_warns_but_attests`]).
#[test]
fn vendored_modules_folder_tree_out_of_sync_warns() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let purl = "pkg:npm/lodash@4.17.21";
    let uuid = "0a0a0a0a-1111-4111-8111-0a0a0a0a0a0b";

    let patched = b"patched npm bytes\n";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let rel = format!(".socket/vendor/npm/{uuid}/lodash-4.17.21.tgz");
    let sha256 = sha256_hex(&write_member_tgz(
        &cwd.join(&rel),
        "package/index.js",
        patched,
    ));
    let record = make_record(
        uuid,
        "package/index.js",
        &after_hash,
        "GHSA-sync-bbbb",
        &["CVE-2026-11"],
    );
    let wiring = write_matrix_wiring(cwd, "npm", uuid, &rel);
    let mut state = VendorState::new();
    state.entries.insert(
        purl.to_string(),
        detached_matrix_entry("npm", purl, uuid, &rel, sha256, record, wiring),
    );
    std::fs::write(
        cwd.join(".socket/vendor/state.json"),
        serde_json::to_string_pretty(&state).expect("serialize vendor state"),
    )
    .expect("write vendor state.json");

    std::fs::write(cwd.join(".yarnrc"), "--modules-folder deps\n").unwrap();
    let installed = cwd.join("deps/lodash");
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::write(
        installed.join("package.json"),
        r#"{"name":"lodash","version":"4.17.21"}"#,
    )
    .unwrap();
    std::fs::write(installed.join("index.js"), b"original unpatched bytes\n").unwrap();

    let (code, env) = vex_json(cwd, &[]);
    assert_eq!(code, Some(0), "{env}");
    let w = env["warnings"]
        .as_array()
        .and_then(|ws| ws.iter().find(|w| w["code"] == "vendored_tree_out_of_sync"))
        .unwrap_or_else(|| panic!("expected a vendored_tree_out_of_sync warning: {env}"));
    assert!(w["detail"].as_str().unwrap().contains(purl), "{w}");
}
