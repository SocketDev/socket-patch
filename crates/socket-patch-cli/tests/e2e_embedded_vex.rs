//! End-to-end tests for embedded OpenVEX generation via `--vex` on the
//! `apply`, `scan`, and `vendor` subcommands.
//!
//! These exercise the *integration* added on top of the core `vex`
//! pipeline (which `e2e_vex.rs` already covers): that a successful
//! `apply`/`scan` writes the VEX document, folds a `vex` summary into the
//! JSON envelope, and — per the fail-the-command contract — flips the
//! exit code (and surfaces an `error`) when VEX generation fails.
//!
//! All offline: `apply` runs against a pre-seeded `.socket/blobs/` cache,
//! and the `scan` cases find zero installed packages so no API call fires.

#[path = "common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use socket_patch_core::manifest::schema::{
    PatchFileInfo, PatchManifest, PatchRecord, VulnerabilityInfo,
};

/// Build a `Command` for the CLI with the hermetic `SOCKET_*` environment of
/// `tests/common/hermetic.rs`: ambient `SOCKET_*` vars (other than a
/// telemetry opt-out) are removed from the child, and the config,
/// update-check and telemetry opt-outs are forced on.
///
/// Every embedded-VEX flag has an env fallback (`--vex`/`SOCKET_VEX`,
/// `--vex-product`/`SOCKET_VEX_PRODUCT`, `--vex-no-verify`/
/// `SOCKET_VEX_NO_VERIFY`, `--vex-doc-id`, `--vex-compact`), as do the
/// `GlobalArgs` (`SOCKET_OFFLINE`, `SOCKET_API_TOKEN`,
/// `SOCKET_ORG_SLUG`, …). If the ambient environment leaks any of these into
/// the child, a test silently stops exercising the path it names —
/// `apply_vex_failure_flips_exit_code` would no longer hit
/// product-detection failure if `SOCKET_VEX_PRODUCT` were exported, and the
/// verify/no-verify split between the two `scan` tests would collapse under
/// an exported `SOCKET_VEX_NO_VERIFY`. Removing the whole prefix from the
/// child (the parent env is never mutated, so tests stay independent and
/// need no serialization) makes the explicit CLI flags the sole source of
/// truth.
fn cli() -> Command {
    common::hermetic::binary_command()
}

fn write_manifest(cwd: &Path, manifest: &PatchManifest) {
    let dir = cwd.join(".socket");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(manifest).unwrap(),
    )
    .unwrap();
}

/// One-file, one-vuln patch record.
fn make_record(
    uuid: &str,
    file_name: &str,
    before_hash: &str,
    after_hash: &str,
    vuln_id: &str,
    cves: &[&str],
) -> PatchRecord {
    let mut files = HashMap::new();
    files.insert(
        file_name.to_string(),
        PatchFileInfo {
            before_hash: before_hash.to_string(),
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

/// Lay down a synthetic npm package with a single file at `before`
/// content, plus the matching `after` blob in `.socket/blobs/`, and a
/// manifest entry so an offline `apply` can patch it in place.
///
/// Returns the `after_hash` (the on-disk hash once patched) so callers can
/// assert post-apply state.
fn seed_offline_apply(cwd: &Path) -> String {
    let before = b"before contents\n";
    let after = b"after contents\n";
    let before_hash = compute_git_sha256_from_bytes(before);
    let after_hash = compute_git_sha256_from_bytes(after);

    let pkg = cwd.join("node_modules").join("vuln-pkg");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        r#"{"name":"vuln-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(pkg.join("index.js"), before).unwrap();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/vuln-pkg@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            &before_hash,
            &after_hash,
            "GHSA-aaaa-bbbb-cccc",
            &["CVE-2024-0001"],
        ),
    );
    write_manifest(cwd, &manifest);

    let blobs = cwd.join(".socket").join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(blobs.join(&after_hash), after).unwrap();

    after_hash
}

/// Assert a VEX statement is the fully-formed `not_affected` attestation
/// our builder is contracted to emit for an applied/trusted patch:
/// correct vulnerability name + CVE aliases, the supplied product as the
/// statement product, the patched package pinned as a subcomponent, and
/// the spec-required `not_affected` + justification pairing. This is the
/// substance of an embedded VEX doc — counting `statements.len() == 1`
/// alone would stay green even if the status flipped to `affected`, the
/// CVE alias vanished, or the subcomponent were dropped.
fn assert_not_affected_statement(
    stmt: &Value,
    expect_vuln: &str,
    expect_cve: &str,
    expect_product: &str,
    expect_subcomponent: &str,
) {
    assert_eq!(
        stmt["vulnerability"]["name"], expect_vuln,
        "statement vulnerability name"
    );

    let aliases = stmt["vulnerability"]["aliases"]
        .as_array()
        .expect("vulnerability.aliases is an array");
    assert!(
        aliases.iter().any(|a| a == expect_cve),
        "CVE alias {expect_cve} must be present in {aliases:?}"
    );

    // VEX semantics: an applied/trusted patch is `not_affected` with the
    // inline-mitigation justification. Anything else is a regression.
    assert_eq!(
        stmt["status"], "not_affected",
        "applied patch must be attested not_affected, got {:?}",
        stmt["status"]
    );
    assert_eq!(
        stmt["justification"], "inline_mitigations_already_exist",
        "not_affected requires the inline-mitigation justification"
    );

    let products = stmt["products"].as_array().expect("statement.products");
    assert_eq!(
        products.len(),
        2,
        "the project, then the patched package as a product of its own"
    );
    assert_eq!(products[1]["@id"], expect_subcomponent);
    assert_eq!(
        products[0]["@id"], expect_product,
        "product comes from --vex-product"
    );

    let subs = products[0]["subcomponents"]
        .as_array()
        .expect("product.subcomponents is an array");
    assert!(
        subs.iter().any(|s| s["@id"] == expect_subcomponent),
        "patched package {expect_subcomponent} must be pinned as a subcomponent, got {subs:?}"
    );

    // The impact statement ties the attestation back to a concrete patch.
    assert!(
        stmt["impact_statement"]
            .as_str()
            .map(|s| s.contains("Socket patch"))
            .unwrap_or(false),
        "impact_statement should reference the Socket patch, got {:?}",
        stmt["impact_statement"]
    );
}

// ──────────────────────────────────────────────────────────────────────
// apply --vex
// ──────────────────────────────────────────────────────────────────────

/// Regression (#356): an npm alias (`"lp": "npm:vuln-pkg@1.0.0"`) installs
/// the real `vuln-pkg@1.0.0` at `node_modules/lp`. `apply` must patch that
/// copy, both on its own (it used to report `package_not_installed`) and
/// beside a plain `node_modules/vuln-pkg` copy (it used to patch only the
/// plain copy, and the in-run VEX attested the purl while `require('lp')`
/// still loaded the unpatched file).
#[test]
fn apply_vex_patches_npm_alias_copies() {
    for (label, with_plain_copy) in [("alias only", false), ("plain + alias", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let after_hash = seed_offline_apply(cwd);
        let plain = cwd.join("node_modules/vuln-pkg");
        let alias = cwd.join("node_modules/lp");
        let scoped_alias = cwd.join("node_modules/@x/vp");
        for copy in [&alias, &scoped_alias] {
            std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
            copy_dir(&plain, copy);
        }
        if !with_plain_copy {
            std::fs::remove_dir_all(&plain).unwrap();
        }
        let vex_path = cwd.join("apply.vex.json");

        let out = cli()
            .args([
                "apply",
                "--cwd",
                cwd.to_str().unwrap(),
                "--offline",
                "--vex",
                vex_path.to_str().unwrap(),
                "--vex-product",
                "pkg:npm/my-app@1.0.0",
            ])
            .output()
            .expect("invoke apply");
        assert!(
            out.status.success(),
            "{label}: apply --vex should exit 0. stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let mut copies = vec![&alias, &scoped_alias];
        if with_plain_copy {
            copies.push(&plain);
        }
        for copy in copies {
            let on_disk = std::fs::read(copy.join("index.js")).unwrap();
            assert_eq!(
                compute_git_sha256_from_bytes(&on_disk),
                after_hash,
                "{label}: {} must be patched",
                copy.display()
            );
        }
        let doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
        let stmts = doc["statements"].as_array().unwrap();
        assert_eq!(stmts.len(), 1, "{label}: doc:\n{doc}");
        assert_not_affected_statement(
            &stmts[0],
            "GHSA-aaaa-bbbb-cccc",
            "CVE-2024-0001",
            "pkg:npm/my-app@1.0.0",
            "pkg:npm/vuln-pkg@1.0.0",
        );
    }
}

/// Copy the files of one flat package dir (`seed_offline_apply`'s layout).
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn apply_vex_writes_document_on_success() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let after_hash = seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke apply");
    assert!(
        out.status.success(),
        "apply --vex should exit 0. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The patch was actually applied.
    let on_disk = std::fs::read(cwd.join("node_modules/vuln-pkg/index.js")).unwrap();
    assert_eq!(compute_git_sha256_from_bytes(&on_disk), after_hash);

    // The VEX doc landed at --vex with a statement for our GHSA.
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
    assert_eq!(doc["@context"], "https://openvex.dev/ns/v0.2.0");
    assert_eq!(doc["version"], 1, "OpenVEX revision counter starts at 1");
    assert!(
        doc["author"]
            .as_str()
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        "document must carry a non-empty author, got {:?}",
        doc["author"]
    );
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1);
    assert_not_affected_statement(
        &stmts[0],
        "GHSA-aaaa-bbbb-cccc",
        "CVE-2024-0001",
        "pkg:npm/my-app@1.0.0",
        "pkg:npm/vuln-pkg@1.0.0",
    );
}

/// vlt: agent `apply --vex` patches every `.vlt` store copy (a peer
/// variant included) and attests it.
#[test]
fn apply_vex_attests_a_vlt_store_install() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let before = b"before contents\n";
    let after = b"after contents\n";
    let before_hash = compute_git_sha256_from_bytes(before);
    let after_hash = compute_git_sha256_from_bytes(after);
    std::fs::write(
        cwd.join("vlt-lock.json"),
        "{\n  \"lockfileVersion\": 1,\n  \"options\": {},\n  \"nodes\": {\n    \
         \"~npm~vuln-pkg@1.0.0\": [0,\"vuln-pkg\",\"sha512-x==\"]\n  },\n  \"edges\": {}\n}\n",
    )
    .unwrap();
    let copies = [
        "node_modules/.vlt/~npm~vuln-pkg@1.0.0/node_modules/vuln-pkg",
        "node_modules/.vlt/~npm~vuln-pkg@1.0.0~peer.0df72515a50372ba/node_modules/vuln-pkg",
    ];
    for copy in copies {
        let pkg = cwd.join(copy);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            r#"{"name":"vuln-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(pkg.join("index.js"), before).unwrap();
    }
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/vuln-pkg@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            &before_hash,
            &after_hash,
            "GHSA-aaaa-bbbb-cccc",
            &["CVE-2024-0001"],
        ),
    );
    let socket = cwd.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(&after_hash), after).unwrap();
    let vex_path = cwd.join("apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke apply");
    assert!(
        out.status.success(),
        "apply --vex should exit 0. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for copy in copies {
        let on_disk = std::fs::read(cwd.join(copy).join("index.js")).unwrap();
        assert_eq!(
            compute_git_sha256_from_bytes(&on_disk),
            after_hash,
            "{copy}"
        );
    }
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "{doc}");
    assert_not_affected_statement(
        &stmts[0],
        "GHSA-aaaa-bbbb-cccc",
        "CVE-2024-0001",
        "pkg:npm/my-app@1.0.0",
        "pkg:npm/vuln-pkg@1.0.0",
    );
}

#[test]
fn apply_json_envelope_carries_vex_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke apply");
    assert!(out.status.success());

    let env: Value = serde_json::from_slice(&out.stdout).expect("apply envelope JSON");
    assert_eq!(env["command"], "apply");
    assert_eq!(env["status"], "success");
    assert_eq!(env["vex"]["statements"], 1);
    assert_eq!(env["vex"]["format"], "openvex-0.2.0");
    assert_eq!(env["vex"]["path"], vex_path.to_str().unwrap());
    assert!(vex_path.exists());

    // The envelope's reported count must match what actually landed on
    // disk — otherwise a stub could report `statements: 1` while writing
    // an empty (or absent) document.
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
    let stmts = doc["statements"].as_array().expect("doc.statements array");
    assert_eq!(
        stmts.len(),
        env["vex"]["statements"].as_u64().unwrap() as usize,
        "envelope vex.statements must equal the written document's statement count"
    );
    assert_not_affected_statement(
        &stmts[0],
        "GHSA-aaaa-bbbb-cccc",
        "CVE-2024-0001",
        "pkg:npm/my-app@1.0.0",
        "pkg:npm/vuln-pkg@1.0.0",
    );
}

/// `--dry-run` applies nothing, so embedded VEX generation must be
/// skipped entirely (verifying the deliberately-unapplied tree would
/// classify every patch `not_applied` and exit 1 with
/// `no_applicable_patches`). A dry run must exit 0, report no `vex` summary,
/// and never write an attestation file.
#[test]
fn apply_dry_run_skips_embedded_vex() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--dry-run",
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke apply");
    assert!(
        out.status.success(),
        "a clean dry run must exit 0 even with --vex requested. stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let env: Value = serde_json::from_slice(&out.stdout).expect("apply envelope JSON");
    assert_eq!(env["command"], "apply");
    assert_eq!(env["dryRun"], true);
    assert_eq!(env["status"], "success");
    assert!(
        env["vex"].is_null(),
        "no vex summary may be reported on a dry run, got {:?}",
        env["vex"]
    );
    assert!(
        !vex_path.exists(),
        "a dry run must not write a VEX document"
    );

    // And the dry run must not have touched the package.
    let on_disk = std::fs::read(cwd.join("node_modules/vuln-pkg/index.js")).unwrap();
    assert_eq!(on_disk, b"before contents\n");
}

#[test]
fn apply_vex_failure_flips_exit_code() {
    // Apply succeeds, but no product PURL can be detected (no root
    // package.json / git remote) and none was supplied → VEX generation
    // fails → the whole command exits non-zero and writes no file.
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
        ])
        .output()
        .expect("invoke apply");
    assert!(
        !out.status.success(),
        "a requested-but-failed VEX must flip the exit code"
    );

    let env: Value = serde_json::from_slice(&out.stdout).expect("apply envelope JSON");
    assert_eq!(env["status"], "error");
    assert_eq!(env["error"]["code"], "product_undetected");
    assert!(!vex_path.exists(), "no VEX file on failure");

    // Patch still applied (apply itself succeeded before VEX failed).
    let on_disk = std::fs::read(cwd.join("node_modules/vuln-pkg/index.js")).unwrap();
    assert_eq!(&on_disk, b"after contents\n");
}

/// `--silent` means "errors only", never "nothing" (CLI_CONTRACT): a
/// requested-but-failed VEX still exits 1, and the failure message must
/// reach stderr: the human-readable VEX status block must not gate its
/// error arm on `!silent`. Same fixture as `apply_vex_failure_flips_exit_code`:
/// apply succeeds offline, then product detection fails (no root
/// package.json / git remote, no `--vex-product`).
#[test]
fn apply_silent_vex_failure_keeps_error_output() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--silent",
            "--vex",
            vex_path.to_str().unwrap(),
        ])
        .output()
        .expect("invoke apply");
    assert!(
        !out.status.success(),
        "a requested-but-failed VEX must flip the exit code even under --silent"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.trim().is_empty(),
        "--silent must produce no stdout; got {stdout:?}"
    );
    assert!(
        stderr.contains("VEX generation failed"),
        "--silent must NOT suppress the VEX failure message; got {stderr:?}"
    );

    // Control run: the same failure WITHOUT --silent must print the same
    // error (re-running on the patched tree is still a successful apply —
    // "already patched" — so VEX still runs and still fails) — otherwise
    // the assertion above could pass against a message that never prints
    // for anyone.
    let loud = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--vex",
            vex_path.to_str().unwrap(),
        ])
        .output()
        .expect("invoke apply");
    assert!(!loud.status.success());
    let loud_stderr = String::from_utf8_lossy(&loud.stderr);
    assert!(
        loud_stderr.contains("VEX generation failed"),
        "non-silent VEX failure must print the error; got {loud_stderr:?}"
    );
}

/// Failed-run hygiene: a `--vex` failure must remove a PRIOR run's OpenVEX
/// document parked at the output path. Attestation semantics demand it — a
/// pipeline reusing one path (`apply --vex out.json` on every CI run) must
/// not ship yesterday's `not_affected` doc for a tree this run could no
/// longer attest. Same `product_undetected` fixture as
/// `apply_vex_failure_flips_exit_code`, plus a pre-seeded stale doc.
#[test]
fn apply_vex_failure_removes_stale_openvex_doc() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");
    std::fs::write(
        &vex_path,
        r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:uuid:stale","author":"Socket","timestamp":"2020-01-01T00:00:00Z","version":1,"statements":[]}"#,
    )
    .expect("seed stale OpenVEX doc");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().expect("tempdir path is UTF-8"),
            "--offline",
            "--json",
            "--vex",
            vex_path.to_str().expect("vex path is UTF-8"),
        ])
        .output()
        .expect("invoke apply");
    assert!(!out.status.success(), "VEX failure must flip the exit code");
    let env: Value = serde_json::from_slice(&out.stdout).expect("apply envelope JSON");
    assert_eq!(env["error"]["code"], "product_undetected");
    assert!(
        !vex_path.exists(),
        "a failed run must remove the stale prior OpenVEX doc at --vex"
    );
}

/// The stale-doc removal is guarded: only a file that is recognizably an
/// OpenVEX document is deleted. A mistyped `--vex` pointing at an unrelated
/// file must survive the failed run byte-identical — the cleanup exists to
/// prevent stale attestations, not to destroy user data.
#[test]
fn apply_vex_failure_preserves_non_openvex_file() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let precious = cwd.join("precious.txt");
    let original = b"not an openvex document {".to_vec();
    std::fs::write(&precious, &original).expect("seed precious non-OpenVEX file");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().expect("tempdir path is UTF-8"),
            "--offline",
            "--json",
            "--vex",
            precious.to_str().expect("precious path is UTF-8"),
        ])
        .output()
        .expect("invoke apply");
    assert!(!out.status.success());
    assert_eq!(
        std::fs::read(&precious).expect("read precious file back"),
        original,
        "a non-OpenVEX file at the output path must survive a failed run"
    );
}

/// An unwritable `--vex` path fails with `write_failed`, and the message
/// must name the path and the operation — the bare io::Error ("No such file
/// or directory (os error 2)") diagnosed nothing in a CI log.
#[test]
fn apply_vex_write_failure_names_path() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let bad_path = cwd.join("no-such-dir/apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().expect("tempdir path is UTF-8"),
            "--offline",
            "--json",
            "--vex",
            bad_path.to_str().expect("vex path is UTF-8"),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke apply");
    assert!(!out.status.success(), "write failure must flip the exit");
    let env: Value = serde_json::from_slice(&out.stdout).expect("apply envelope JSON");
    assert_eq!(env["error"]["code"], "write_failed", "{env}");
    let msg = env["error"]["message"]
        .as_str()
        .expect("error.message is a string");
    assert!(
        msg.contains("Failed to write VEX document") && msg.contains("no-such-dir"),
        "the error must name the operation and the path; got {msg:?}"
    );
}

/// A non-IRI `--vex-product` is honored verbatim (help text: "PURL /
/// identifier") but must warn on stderr in human mode — the OpenVEX product
/// @id is spec-typed as an IRI and strict consumers may reject a bare name.
#[test]
fn apply_vex_product_non_iri_warns_in_human_mode() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().expect("tempdir path is UTF-8"),
            "--offline",
            "--vex",
            vex_path.to_str().expect("vex path is UTF-8"),
            "--vex-product",
            "my app",
        ])
        .output()
        .expect("invoke apply");
    assert!(
        out.status.success(),
        "a non-IRI product is a warning, never a hard reject. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Warning:") && stderr.contains("IRI"),
        "human mode must warn about the non-IRI product; got {stderr:?}"
    );
    // Honored verbatim in the written doc.
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&vex_path).expect("read written VEX doc"))
            .expect("parse written VEX doc");
    assert_eq!(doc["statements"][0]["products"][0]["@id"], "my app");
}

/// Under `--json` the run-level VEX advisories are silenced on stderr
/// (`note_warning` skips the print), so the envelope's `vex.warnings` is
/// the ONLY channel they reach a consumer on: the embedded hosts' `vex`
/// summary must carry them (not just `statements`), or a non-IRI product's
/// warning would be absent from the envelope AND from stderr.
#[test]
fn apply_json_vex_warnings_ride_in_envelope() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");

    let out = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().expect("tempdir path is UTF-8"),
            "--offline",
            "--json",
            "--vex",
            vex_path.to_str().expect("vex path is UTF-8"),
            "--vex-product",
            "my app",
        ])
        .output()
        .expect("invoke apply");
    assert!(
        out.status.success(),
        "a non-IRI product is a warning, never a hard reject. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let env: Value = serde_json::from_slice(&out.stdout).expect("apply envelope JSON");
    assert_eq!(env["vex"]["statements"], 1);
    let warnings = env["vex"]["warnings"]
        .as_array()
        .expect("vex.warnings must be present for a non-IRI product");
    assert!(
        warnings.iter().any(|w| w["code"] == "product_not_iri"
            && w["detail"]
                .as_str()
                .map(|d| d.contains("IRI"))
                .unwrap_or(false)),
        "vex.warnings must carry product_not_iri with a human detail, got {warnings:?}"
    );
    // --json silences the stderr copy — the envelope is the sole channel,
    // so machine consumers must not need to also scrape stderr.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Warning:"),
        "--json must not duplicate the warning on stderr; got {stderr:?}"
    );

    // Control: a clean PURL product raises no advisory, and skip-if-empty
    // pins the `warnings` key ABSENT (not `[]`) so pre-existing consumers
    // see a byte-identical three-key vex object. Re-running on the patched
    // tree is still a successful apply ("already patched"), so VEX runs.
    let clean = cli()
        .args([
            "apply",
            "--cwd",
            cwd.to_str().expect("tempdir path is UTF-8"),
            "--offline",
            "--json",
            "--vex",
            vex_path.to_str().expect("vex path is UTF-8"),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke apply (clean product)");
    assert!(clean.status.success());
    let env: Value = serde_json::from_slice(&clean.stdout).expect("apply envelope JSON");
    assert_eq!(env["vex"]["statements"], 1);
    assert!(
        !env["vex"]
            .as_object()
            .expect("vex summary object")
            .contains_key("warnings"),
        "a warning-free run must omit vex.warnings entirely, got {:?}",
        env["vex"]
    );
}

// ──────────────────────────────────────────────────────────────────────
// scan --vex (read-only; zero installed packages → no network)
// ──────────────────────────────────────────────────────────────────────

#[test]
fn scan_json_vex_no_verify_emits_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    // Manifest with a vuln, but nothing installed on disk. With
    // `--vex-no-verify` the manifest is trusted, so the empty-scan path
    // still produces a document.
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/vuln-pkg@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            &"a".repeat(64),
            &"b".repeat(64),
            "GHSA-aaaa-bbbb-cccc",
            &["CVE-2024-0001"],
        ),
    );
    write_manifest(cwd, &manifest);
    let vex_path = cwd.join("scan.vex.json");

    let out = cli()
        .args([
            "scan",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-no-verify",
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke scan");
    assert!(
        out.status.success(),
        "scan --vex --vex-no-verify should exit 0. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let result: Value = serde_json::from_slice(&out.stdout).expect("scan JSON");
    assert_eq!(result["status"], "success");
    assert_eq!(result["scannedPackages"], 0);
    assert_eq!(result["vex"]["statements"], 1);
    assert_eq!(result["vex"]["format"], "openvex-0.2.0");
    assert_eq!(result["vex"]["path"], vex_path.to_str().unwrap());
    // The one advisory is `--vex-no-verify`'s own disclosure: the statement
    // was emitted with nothing checked on disk (here the package is not
    // even installed), and the summary says so, naming the embedded flag.
    let warnings = result["vex"]["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("expected vex.warnings, got {:?}", result["vex"]));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0]["code"], "vex_not_verified");
    let detail = warnings[0]["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("1 of 1 VEX statement was emitted without on-disk verification")
            && detail.contains("--vex-no-verify"),
        "{detail}"
    );

    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&vex_path).unwrap()).unwrap();
    assert_eq!(
        doc["statements"][0]["impact_statement"],
        "Patched via Socket patch 11111111-1111-4111-8111-111111111111; not verified on disk"
    );
    assert_eq!(doc["@context"], "https://openvex.dev/ns/v0.2.0");
    assert_eq!(doc["version"], 1, "OpenVEX revision counter starts at 1");
    assert!(
        doc["author"]
            .as_str()
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        "document must carry a non-empty author, got {:?}",
        doc["author"]
    );
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1);
    // The envelope's reported count must equal what landed on disk — a stub
    // could otherwise report `statements: 1` while writing an empty doc.
    assert_eq!(
        stmts.len(),
        result["vex"]["statements"].as_u64().unwrap() as usize,
        "envelope vex.statements must equal the written document's count"
    );
    assert_not_affected_statement(
        &stmts[0],
        "GHSA-aaaa-bbbb-cccc",
        "CVE-2024-0001",
        "pkg:npm/my-app@1.0.0",
        "pkg:npm/vuln-pkg@1.0.0",
    );

    // The scan host's warning-population arm (its raw-json! vex object)
    // ships with the scan/vendor host changes and is pinned there
    // (in_process_vendor.rs: vendor_json_vex_warnings_ride_in_envelope);
    // this suite pins the apply host + the skip-if-empty control above.
}

#[test]
fn scan_json_vex_verify_failure_is_error() {
    // Verify mode (default), no installed packages → every manifest entry
    // fails verification → no statements → fail-the-command.
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/vuln-pkg@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            &"a".repeat(64),
            &"b".repeat(64),
            "GHSA-aaaa-bbbb-cccc",
            &["CVE-2024-0001"],
        ),
    );
    write_manifest(cwd, &manifest);
    let vex_path = cwd.join("scan.vex.json");

    let out = cli()
        .args([
            "scan",
            "--cwd",
            cwd.to_str().unwrap(),
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke scan");
    assert!(!out.status.success(), "VEX verify failure must be non-zero");

    let result: Value = serde_json::from_slice(&out.stdout).expect("scan JSON");
    assert_eq!(result["status"], "error");
    assert_eq!(result["error"]["code"], "no_applicable_patches");
    assert!(!vex_path.exists());
}

// ──────────────────────────────────────────────────────────────────────
// vendor --vex (same fail-the-command contract as apply --vex)
// ──────────────────────────────────────────────────────────────────────

/// `vendor --vex` shares apply's fail-the-command contract, but its
/// human-readable mode dropped the VEX outcome entirely: the `Err` arm
/// only marked the JSON envelope — which prints solely under `--json` —
/// so a requested-but-failed VEX flipped the exit from 0 to 1 without a
/// word of diagnosis, with or without `--silent`. Offline fixture: an
/// empty-patches manifest makes vendor itself succeed ("no vendorable
/// patches in scope") and VEX generation then fail deterministically
/// (`no_patches`) before touching the network.
#[test]
fn vendor_human_vex_failure_prints_error() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    write_manifest(cwd, &PatchManifest::new());
    let vex_path = cwd.join("vendor.vex.json");

    // Control: without --vex this exact fixture exits 0 — the failure
    // asserted below is introduced by the VEX side-effect alone.
    let base = cli()
        .args(["vendor", "--cwd", cwd.to_str().unwrap(), "--offline"])
        .output()
        .expect("invoke vendor");
    assert!(
        base.status.success(),
        "vendor without --vex must exit 0 on an empty manifest. stderr:\n{}",
        String::from_utf8_lossy(&base.stderr)
    );

    let out = cli()
        .args([
            "vendor",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke vendor");
    assert!(
        !out.status.success(),
        "a requested-but-failed VEX must flip vendor's exit code"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("VEX generation failed"),
        "human mode must print the VEX failure, got {stderr:?}"
    );
    assert!(!vex_path.exists(), "no VEX file on failure");

    // And under --silent the error must survive ("errors only", never
    // "nothing").
    let silent = cli()
        .args([
            "vendor",
            "--cwd",
            cwd.to_str().unwrap(),
            "--offline",
            "--silent",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:npm/my-app@1.0.0",
        ])
        .output()
        .expect("invoke vendor");
    assert!(!silent.status.success());
    let silent_stderr = String::from_utf8_lossy(&silent.stderr);
    assert!(
        silent_stderr.contains("VEX generation failed"),
        "--silent must NOT suppress the VEX failure message; got {silent_stderr:?}"
    );
}

// ──────────────────────────────────────────────────────────────────────
// A host command that fails before its VEX step (#2315)
// ──────────────────────────────────────────────────────────────────────

/// An OpenVEX document a previous run left at the `--vex` path.
const PREVIOUS_DOC: &str = r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:uuid:previous","author":"Socket","timestamp":"2020-01-01T00:00:00Z","version":1,"statements":[]}"#;

/// The day after a run applied the patch and attested it: the document
/// that run wrote is at the returned path, and the installed file is one
/// the patch was not made for, so the next `apply` fails.
fn attested_then_reinstalled(cwd: &Path) -> std::path::PathBuf {
    seed_offline_apply(cwd);
    let vex_path = cwd.join("apply.vex.json");
    let day1 = cli()
        .args(["apply", "--cwd", cwd.to_str().unwrap(), "--offline"])
        .args(["--json", "--vex", vex_path.to_str().unwrap()])
        .args(["--vex-product", "pkg:npm/my-app@1.0.0"])
        .output()
        .expect("invoke apply");
    assert!(day1.status.success(), "day 1 applies and attests");
    let doc: Value = serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
    assert_eq!(doc["statements"][0]["status"], "not_affected");
    std::fs::write(
        cwd.join("node_modules/vuln-pkg/index.js"),
        b"another build\n",
    )
    .unwrap();
    vex_path
}

/// `apply --vex <path> <extra>` over `cwd`, offline.
fn apply_with_vex(cwd: &Path, vex_path: &Path, extra: &[&str]) -> std::process::Output {
    cli()
        .args(["apply", "--cwd", cwd.to_str().unwrap(), "--offline"])
        .args(["--vex", vex_path.to_str().unwrap()])
        .args(["--vex-product", "pkg:npm/my-app@1.0.0"])
        .args(extra)
        .output()
        .expect("invoke apply")
}

/// How many times a run said it removed the previous document: on stderr,
/// and in the `warnings[]` of a `--json` envelope on stdout.
fn removal_reports(out: &std::process::Output) -> usize {
    let on_stderr = String::from_utf8_lossy(&out.stderr)
        .matches("Removed the previous VEX document at")
        .count();
    let in_envelope = serde_json::from_slice::<Value>(&out.stdout)
        .map(|envelope| {
            common::envelope::warning_codes(&envelope)
                .iter()
                .filter(|code| *code == "vex_stale_doc_removed")
                .count()
        })
        .unwrap_or(0);
    on_stderr + in_envelope
}

/// `apply_vex_failure_removes_stale_openvex_doc` with the failure in the
/// apply itself: the document says `not_affected` for a package this run
/// reports as not patched, so it must not stay at the path.
#[test]
fn failed_apply_removes_the_previous_vex_document() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let vex_path = attested_then_reinstalled(cwd);

    let day2 = apply_with_vex(cwd, &vex_path, &["--json"]);
    assert_eq!(day2.status.code(), Some(1), "the apply fails");
    assert!(
        !vex_path.exists(),
        "a failed apply left the previous run's attestation at --vex: {}",
        std::fs::read_to_string(&vex_path).unwrap_or_default()
    );
    let envelope: Value = serde_json::from_slice(&day2.stdout).expect("apply envelope JSON");
    assert_eq!(envelope["vex"], Value::Null, "{envelope}");
    assert_eq!(
        common::envelope::warning_codes(&envelope),
        ["vex_stale_doc_removed"],
        "{envelope}"
    );
}

/// Human mode says the document went, on stderr; `--silent` removes it
/// without the line.
#[test]
fn failed_apply_says_it_removed_the_previous_vex_document() {
    for (extra, said) in [(&[][..], true), (&["--silent"][..], false)] {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = tmp.path();
        let vex_path = attested_then_reinstalled(cwd);

        let day2 = apply_with_vex(cwd, &vex_path, extra);
        assert_eq!(day2.status.code(), Some(1), "the apply fails");
        assert!(!vex_path.exists(), "{extra:?}: the document stayed");
        let stderr = String::from_utf8_lossy(&day2.stderr);
        assert_eq!(
            stderr.contains("Removed the previous VEX document at"),
            said,
            "{extra:?}: {stderr}"
        );
    }
}

/// A failure before the patches are even read (a manifest that does not
/// parse) removes the document too.
#[test]
fn apply_over_an_unreadable_manifest_removes_the_previous_vex_document() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let vex_path = attested_then_reinstalled(cwd);
    std::fs::write(cwd.join(".socket/manifest.json"), "not json {").unwrap();

    let day2 = apply_with_vex(cwd, &vex_path, &[]);
    assert_eq!(day2.status.code(), Some(1), "the apply fails");
    assert!(!vex_path.exists(), "the document stayed");
    let stderr = String::from_utf8_lossy(&day2.stderr);
    assert!(
        stderr.contains("Removed the previous VEX document at"),
        "{stderr}"
    );
}

/// Only a recognizable OpenVEX document is removed: a mistyped `--vex`
/// naming another file leaves that file as it was.
#[test]
fn failed_apply_keeps_a_file_that_is_not_openvex() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    attested_then_reinstalled(cwd);
    let precious = cwd.join("precious.json");
    let original = br#"{"name":"not an OpenVEX document"}"#.to_vec();
    std::fs::write(&precious, &original).unwrap();

    let day2 = apply_with_vex(cwd, &precious, &["--json"]);
    assert_eq!(day2.status.code(), Some(1), "the apply fails");
    assert_eq!(std::fs::read(&precious).unwrap(), original);
    let envelope: Value = serde_json::from_slice(&day2.stdout).expect("apply envelope JSON");
    assert!(
        common::envelope::warning_codes(&envelope).is_empty(),
        "{envelope}"
    );
}

/// A dry run and `apply --check` change nothing, the document included,
/// whatever they report.
#[test]
fn failed_apply_preview_keeps_the_previous_vex_document() {
    for preview in ["--dry-run", "--check"] {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = tmp.path();
        let vex_path = attested_then_reinstalled(cwd);
        let day1 = std::fs::read(&vex_path).unwrap();

        let out = apply_with_vex(cwd, &vex_path, &[preview]);
        assert_ne!(out.status.code(), Some(0), "{preview}: the patch fits");
        assert_eq!(
            std::fs::read(&vex_path).ok(),
            Some(day1),
            "{preview} touched the document"
        );
    }
}

/// An npm project with one installed package and the previous run's
/// document; the patch API of the returned arguments refuses connections.
fn project_with_unreachable_api(cwd: &Path) -> (std::path::PathBuf, [&'static str; 6]) {
    let pkg = cwd.join("node_modules").join("vuln-pkg");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        r#"{"name":"vuln-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        cwd.join("package.json"),
        r#"{"name":"my-app","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    )
    .unwrap();
    let vex_path = cwd.join("scan.vex.json");
    std::fs::write(&vex_path, PREVIOUS_DOC).unwrap();
    let api = [
        "--api-url",
        "http://127.0.0.1:1",
        "--api-token",
        "token",
        "--org",
        "org",
    ];
    (vex_path, api)
}

/// A scan whose patch lookup fails never reaches its VEX step, in any
/// mode: the previous document goes, and human mode says so.
#[test]
fn failed_scan_removes_the_previous_vex_document() {
    for mode in ["agent", "hosted", "vendored"] {
        for json in [false, true] {
            let tmp = tempfile::tempdir().expect("create tempdir");
            let cwd = tmp.path();
            let (vex_path, api) = project_with_unreachable_api(cwd);

            let out = cli()
                .args(["scan", "--cwd", cwd.to_str().unwrap(), "--yes"])
                .args(["--mode", mode])
                .args(api)
                .args(["--vex", vex_path.to_str().unwrap()])
                .args(["--vex-product", "pkg:npm/my-app@1.0.0"])
                .args(json.then_some("--json"))
                .output()
                .expect("invoke scan");
            assert_eq!(out.status.code(), Some(1), "{mode}: the lookup fails");
            assert!(
                !vex_path.exists(),
                "{mode} (json: {json}): the document stayed"
            );
            // Said once: on stderr, or in the envelope's `warnings[]` when
            // the run got as far as its report.
            assert_eq!(
                removal_reports(&out),
                1,
                "{mode} (json: {json}): {}\n{}",
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }
}

/// A scan dry run that fails leaves the document.
#[test]
fn failed_scan_dry_run_keeps_the_previous_vex_document() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let (vex_path, api) = project_with_unreachable_api(cwd);

    let out = cli()
        .args(["scan", "--cwd", cwd.to_str().unwrap(), "--dry-run"])
        .args(api)
        .args(["--vex", vex_path.to_str().unwrap()])
        .output()
        .expect("invoke scan");
    assert_eq!(out.status.code(), Some(1), "the lookup fails");
    assert_eq!(std::fs::read_to_string(&vex_path).unwrap(), PREVIOUS_DOC);
}

/// `vendor --vex` over a manifest that does not parse fails before its
/// VEX step: the previous document goes. The forms of `vendor` that never
/// write one (`--dry-run`, `--check`, `--revert`) leave it.
#[test]
fn failed_vendor_removes_the_previous_vex_document() {
    for (form, removed) in [
        (&[][..], true),
        (&["--json"][..], true),
        (&["--dry-run"][..], false),
        (&["--check"][..], false),
        // A revert reads no manifest; this one is refused for its scope.
        (&["--revert", "--global"][..], false),
    ] {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let cwd = tmp.path();
        std::fs::create_dir_all(cwd.join(".socket")).unwrap();
        std::fs::write(cwd.join(".socket/manifest.json"), "not json {").unwrap();
        let vex_path = cwd.join("vendor.vex.json");
        std::fs::write(&vex_path, PREVIOUS_DOC).unwrap();

        let out = cli()
            .args(["vendor", "--cwd", cwd.to_str().unwrap(), "--offline"])
            .args(["--vex", vex_path.to_str().unwrap()])
            .args(["--vex-product", "pkg:npm/my-app@1.0.0"])
            .args(form)
            .output()
            .expect("invoke vendor");
        assert_ne!(out.status.code(), Some(0), "{form:?}: the run fails");
        assert_eq!(!vex_path.exists(), removed, "{form:?}");
        assert_eq!(
            removal_reports(&out),
            usize::from(removed),
            "{form:?}: {}\n{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

/// A run refused the project lock knows nothing of the tree: the run that
/// holds the lock may have written the document just before this one
/// started, so the document stays.
#[test]
fn apply_refused_the_lock_keeps_the_previous_vex_document() {
    use fs2::FileExt as _;
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let vex_path = attested_then_reinstalled(cwd);
    let day1 = std::fs::read(&vex_path).unwrap();

    // Another run's lock: same path, a real flock (the e2e_safety_lock.rs
    // pattern).
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(cwd.join(".socket/apply.lock"))
        .expect("open lock file");
    lock_file.try_lock_exclusive().expect("hold the lock");

    for extra in [&[][..], &["--json"][..]] {
        let out = apply_with_vex(cwd, &vex_path, extra);
        assert_eq!(out.status.code(), Some(1), "{extra:?}: the lock is held");
        assert_eq!(std::fs::read(&vex_path).ok().as_ref(), Some(&day1));
        assert_eq!(removal_reports(&out), 0, "{extra:?}");
    }

    // The same run with the lock free fails on the patch and removes it.
    drop(lock_file);
    let out = apply_with_vex(cwd, &vex_path, &[]);
    assert_eq!(out.status.code(), Some(1), "the apply fails");
    assert!(!vex_path.exists(), "the document stayed");
}

/// A file whose `@context` only mentions `openvex.dev` is not an OpenVEX
/// document: a failed apply leaves it as it was.
#[test]
fn failed_apply_keeps_a_file_whose_context_only_mentions_openvex() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    attested_then_reinstalled(cwd);
    let other = cwd.join("metadata.json");
    let original = br#"{"@context":"https://example.org/ns/openvex.dev-metadata","statements":[]}"#;
    std::fs::write(&other, original).unwrap();

    let out = apply_with_vex(cwd, &other, &[]);
    assert_eq!(out.status.code(), Some(1), "the apply fails");
    assert_eq!(std::fs::read(&other).unwrap(), original);
    assert_eq!(removal_reports(&out), 0);
}

/// While an apply waits for the project lock, the run holding it writes a
/// new document. The apply then takes the lock and fails: the document
/// predates its work, so it goes like any previous one.
#[test]
fn apply_that_waited_for_the_lock_removes_the_document_written_meanwhile() {
    use fs2::FileExt as _;
    let tmp = tempfile::tempdir().expect("create tempdir");
    let cwd = tmp.path();
    let vex_path = attested_then_reinstalled(cwd);
    let day1 = std::fs::read_to_string(&vex_path).unwrap();

    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(cwd.join(".socket/apply.lock"))
        .expect("open lock file");
    lock_file.try_lock_exclusive().expect("hold the lock");

    let waiting = cli()
        .args(["apply", "--cwd", cwd.to_str().unwrap(), "--offline"])
        .args(["--lock-timeout", "60"])
        .args(["--vex", vex_path.to_str().unwrap()])
        .args(["--vex-product", "pkg:npm/my-app@1.0.0"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn apply");
    // Give the apply time to read the document it starts with and to
    // begin its wait (it says nothing while it waits on a pipe). An apply
    // that starts later than this reads the new document from the start,
    // and must remove it all the same.
    std::thread::sleep(std::time::Duration::from_secs(2));

    // The run holding the lock writes its document, then lets go.
    let newer = day1.replacen("\"version\": 1", "\"version\": 2", 1);
    assert_ne!(newer, day1, "the fixture document carries a version");
    std::fs::write(&vex_path, &newer).unwrap();
    drop(lock_file);

    let out = waiting.wait_with_output().expect("wait for apply");
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "the apply fails: {said}");
    assert!(!vex_path.exists(), "the document stayed: {said}");
    assert_eq!(removal_reports(&out), 1, "{said}");
}
