//! End-to-end tests for the `socket-patch vex` subcommand.
//!
//! Validates the OpenVEX document shape produced by a real invocation
//! of the compiled binary. When `vexctl` is on `PATH` the test also
//! pipes the output through `vexctl merge` (a single-file parse gate,
//! since vexctl has no `validate` subcommand) to confirm spec
//! conformance — the CI workflow installs vexctl before the test
//! step, so this branch is exercised in CI.
//!
//! Layered tests (no-network, no-disk-state required):
//!   1. `--no-verify` against a fixture manifest with multi-CVE vulns
//!   2. `--no-verify` with two patches sharing a GHSA (alias-merge path)
//!   3. error path: empty manifest exits non-zero with no doc
//!   4. verify-mode against patched files laid on disk
//!   5. verify-mode where one patch file is missing → omitted + warning

#[path = "common/cargo_lock_source.rs"]
mod cargo_lock_source;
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
/// Every flag these tests rely on has an env fallback: `--product`/
/// `SOCKET_VEX_PRODUCT`, `--no-verify`/`SOCKET_VEX_NO_VERIFY`, `--doc-id`/
/// `SOCKET_VEX_DOC_ID`, `--output`/`SOCKET_VEX_OUTPUT`, `--compact`/
/// `SOCKET_VEX_COMPACT`, plus the `GlobalArgs` set (`SOCKET_JSON`,
/// `SOCKET_OFFLINE`, `SOCKET_ECOSYSTEMS`, `SOCKET_GLOBAL_PREFIX`,
/// `SOCKET_CWD`, `SOCKET_MANIFEST_PATH`, `SOCKET_API_TOKEN`, …). If the
/// ambient environment leaks any of these into the child, a test silently
/// stops exercising the path it names — an exported `SOCKET_VEX_NO_VERIFY`
/// would route the verify-mode tests through the no-verify path (so the
/// on-disk hash check is never run), and an exported `SOCKET_VEX_PRODUCT`
/// would defeat both auto-detect tests by supplying the product the test
/// claims the binary inferred. Removing the whole prefix from the child
/// (the parent env is never mutated, so tests stay independent and need no
/// serialization) makes the explicit CLI flags the sole source of truth.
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

/// Patch record with one file (whose hashes you choose) and one
/// vulnerability.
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

// ──────────────────────────────────────────────────────────────────────
// no-verify path
// ──────────────────────────────────────────────────────────────────────

#[test]
fn no_verify_emits_valid_openvex() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/lodash@4.17.20".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-aaaa-bbbb-cccc",
            &["CVE-2024-1111", "CVE-2024-1112"],
        ),
    );
    manifest.patches.insert(
        "pkg:npm/minimist@1.2.0".to_string(),
        make_record(
            "22222222-2222-4222-8222-222222222222",
            "package/index.js",
            "c".repeat(64).as_str(),
            "d".repeat(64).as_str(),
            "GHSA-dddd-eeee-ffff",
            &["CVE-2024-2222"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--product",
            "pkg:npm/test-app@1.0.0",
            "--doc-id",
            "urn:uuid:fixed-test-id",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "vex exited non-zero. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).unwrap();
    let doc: Value = serde_json::from_str(&stdout).expect("vex stdout must be valid JSON");

    assert_eq!(doc["@context"], "https://openvex.dev/ns/v0.2.0");
    assert_eq!(doc["@id"], "urn:uuid:fixed-test-id");
    assert_eq!(doc["author"], "Socket");
    assert_eq!(doc["version"], 1);
    assert!(doc["tooling"]
        .as_str()
        .unwrap()
        .starts_with("socket-patch "));

    let statements = doc["statements"].as_array().unwrap();
    assert_eq!(statements.len(), 2, "one statement per GHSA");

    // Statements are sorted by vuln id (BTreeMap order).
    let s0 = &statements[0];
    assert_eq!(s0["vulnerability"]["name"], "GHSA-aaaa-bbbb-cccc");
    let aliases = s0["vulnerability"]["aliases"].as_array().unwrap();
    assert_eq!(aliases.len(), 2);
    assert_eq!(aliases[0], "CVE-2024-1111");
    assert_eq!(aliases[1], "CVE-2024-1112");
    assert_eq!(s0["status"], "not_affected");
    assert_eq!(s0["justification"], "inline_mitigations_already_exist");

    let products = s0["products"].as_array().unwrap();
    assert_eq!(products.len(), 2);
    assert_eq!(products[0]["@id"], "pkg:npm/test-app@1.0.0");
    let subs = products[0]["subcomponents"].as_array().unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0]["@id"], "pkg:npm/lodash@4.17.20");
    assert_eq!(products[1]["@id"], "pkg:npm/lodash@4.17.20");
    assert!(products[1].get("subcomponents").is_none());

    maybe_validate_with_vexctl(&stdout);
}

#[test]
fn two_patches_sharing_ghsa_merge_subcomponents() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/foo@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/a.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-shared",
            &["CVE-SHARED"],
        ),
    );
    manifest.patches.insert(
        "pkg:npm/bar@2.0.0".to_string(),
        make_record(
            "22222222-2222-4222-8222-222222222222",
            "package/b.js",
            "c".repeat(64).as_str(),
            "d".repeat(64).as_str(),
            "GHSA-shared",
            &["CVE-SHARED"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(out.status.success());

    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "shared GHSA collapses into one statement");

    let subs = stmts[0]["products"][0]["subcomponents"].as_array().unwrap();
    assert_eq!(subs.len(), 2);
    let ids: Vec<&str> = subs.iter().map(|s| s["@id"].as_str().unwrap()).collect();
    assert!(ids.contains(&"pkg:npm/foo@1.0.0"));
    assert!(ids.contains(&"pkg:npm/bar@2.0.0"));
}

// ──────────────────────────────────────────────────────────────────────
// Cross-ecosystem AGENT matrix — the agent-mode twin of
// `e2e_vex_redirect::no_verify_attests_redirected_patches_across_ecosystems`.
// One manifest patch per non-Deno ecosystem (qualified PURLs for the
// release-variant ones: pypi `?artifact_id=`, gem `?platform=`, maven
// `?classifier=&ext=`), and `--no-verify` attests straight from the
// manifest with no installed tree.
//
// Unlike the redirect matrix — whose patches bypass `Ecosystem::from_purl`
// via the `redirected` set — an agent patch routes through
// `Ecosystem::from_purl`. Each statement must
// carry a PLAIN impact statement (NO `(vendored)`/`(redirected)` marker — that
// is what distinguishes agent provenance) and preserve the (possibly
// qualified) PURL verbatim as the subcomponent id.
#[test]
fn no_verify_attests_agent_patches_across_ecosystems() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    // (manifest purl, GHSA id, patch uuid). Distinct uuids so each statement's
    // plain impact string is uniquely pinned to its patch.
    let cases: &[(&str, &str, &str)] = &[
        (
            "pkg:npm/left-pad@1.3.0",
            "GHSA-eco-npm",
            "11111111-1111-4111-8111-111111111111",
        ),
        (
            "pkg:pypi/six@1.16.0?artifact_id=sdist",
            "GHSA-eco-pypi",
            "22222222-2222-4222-8222-222222222222",
        ),
        (
            "pkg:cargo/serde@1.0.0",
            "GHSA-eco-cargo",
            "33333333-3333-4333-8333-333333333333",
        ),
        (
            "pkg:gem/rack@2.2.3?platform=ruby",
            "GHSA-eco-gem",
            "44444444-4444-4444-8444-444444444444",
        ),
        (
            "pkg:golang/github.com/foo/bar@v1.4.2",
            "GHSA-eco-golang",
            "55555555-5555-4555-8555-555555555555",
        ),
        (
            "pkg:maven/org.example/lib@1.0.0?classifier=native&ext=jar",
            "GHSA-eco-maven",
            "66666666-6666-4666-8666-666666666666",
        ),
        (
            "pkg:nuget/Newtonsoft.Json@13.0.1",
            "GHSA-eco-nuget",
            "77777777-7777-4777-8777-777777777777",
        ),
        (
            "pkg:composer/monolog/monolog@2.0.0",
            "GHSA-eco-composer",
            "88888888-8888-4888-8888-888888888888",
        ),
    ];

    let mut manifest = PatchManifest::new();
    for (purl, ghsa, uuid) in cases {
        manifest.patches.insert(
            purl.to_string(),
            make_record(
                uuid,
                "package/index.js",
                "a".repeat(64).as_str(),
                "b".repeat(64).as_str(),
                ghsa,
                &["CVE-2024-1"],
            ),
        );
    }
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "every ecosystem's agent patch must attest. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc: Value = serde_json::from_slice(&out.stdout).expect("VEX JSON on stdout");
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        cases.len(),
        "every ecosystem's agent patch must be attested (one statement each): {doc}"
    );
    for (purl, ghsa, uuid) in cases {
        let st = stmts
            .iter()
            .find(|s| s["vulnerability"]["name"] == *ghsa)
            .unwrap_or_else(|| panic!("missing statement for {ghsa}: {doc}"));
        assert_eq!(st["status"], "not_affected");
        let impact = st["impact_statement"]
            .as_str()
            .unwrap_or_else(|| panic!("impact_statement missing for {ghsa}: {doc}"));
        // Plain agent phrasing plus `--no-verify`'s disclosure — the
        // exact-equality check simultaneously proves there is NO
        // `(vendored)`/`(redirected)` provenance marker appended.
        assert_eq!(
            impact,
            format!("Patched via Socket patch {uuid}; not verified on disk"),
            "{ghsa} must carry the PLAIN agent impact statement (no provenance marker)"
        );
        assert!(
            !impact.contains("(vendored)") && !impact.contains("(redirected)"),
            "{ghsa} agent attestation must have no provenance marker: {impact}"
        );
        assert_eq!(
            st["products"][0]["subcomponents"][0]["@id"], *purl,
            "the (possibly qualified) PURL must survive verbatim as the subcomponent id"
        );
    }

    maybe_validate_with_vexctl(&String::from_utf8_lossy(&out.stdout));
}

#[test]
fn empty_manifest_exits_non_zero_with_no_doc() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    write_manifest(cwd, &PatchManifest::new());

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    // Empty manifest is the soft "nothing to attest" case → exit 1
    // (distinct from a missing/unreadable manifest, which is exit 2).
    assert_eq!(
        out.status.code(),
        Some(1),
        "empty manifest must exit 1 (no_patches). stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Nothing on stdout — the VEX itself isn't written.
    assert!(
        out.stdout.is_empty(),
        "stdout should be empty when no doc is produced. got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Error"), "got: {stderr}");
    assert!(
        stderr.contains("Manifest is empty"),
        "stderr must explain the manifest is empty, not some other error. got: {stderr}"
    );
}

#[test]
fn missing_manifest_exits_non_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let out = cli()
        .args([
            "vex",
            "--cwd",
            tmp.path().to_str().unwrap(),
            "--no-verify",
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    // Missing manifest is a hard failure → exit 2 (not the soft exit-1
    // "empty manifest" case).
    assert_eq!(
        out.status.code(),
        Some(2),
        "missing manifest must exit 2 (manifest_not_found). stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "no doc when manifest is missing");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("No patches in this project; nothing to attest."),
        "got: {stderr}"
    );
}

#[test]
fn json_envelope_requires_output() {
    let tmp = tempfile::tempdir().unwrap();
    write_manifest(tmp.path(), &PatchManifest::new());

    let out = cli()
        .args([
            "vex",
            "--cwd",
            tmp.path().to_str().unwrap(),
            "--no-verify",
            "--json",
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(!out.status.success());
    // --json forces envelope-on-stdout, which we then assert lives in stdout.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let env: Value = serde_json::from_str(&stdout).expect("envelope JSON");
    assert_eq!(env["status"], "error");
    assert_eq!(env["error"]["code"], "json_requires_output");
}

#[test]
fn json_envelope_with_output_emits_both() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/x@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-zzzz",
            &["CVE-9999"],
        ),
    );
    write_manifest(cwd, &manifest);
    let vex_path = cwd.join("out.vex.json");

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(out.status.success());

    // Envelope on stdout.
    let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON");
    assert_eq!(env["command"], "vex");
    assert_eq!(env["status"], "success");
    assert_eq!(env["summary"]["verified"], 1);

    // VEX doc at --output.
    let vex_text = std::fs::read_to_string(&vex_path).unwrap();
    let doc: Value = serde_json::from_str(&vex_text).unwrap();
    assert_eq!(doc["@context"], "https://openvex.dev/ns/v0.2.0");
    assert_eq!(doc["statements"].as_array().unwrap().len(), 1);

    maybe_validate_with_vexctl(&vex_text);
}

#[test]
fn auto_detect_prefers_git_remote_over_package_json() {
    // Both signals present; the binary must surface the git-remote PURL.
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    std::fs::write(
        cwd.join("package.json"),
        r#"{"name":"from-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    let git_dir = cwd.join(".git");
    std::fs::create_dir_all(&git_dir).unwrap();
    std::fs::write(
        git_dir.join("config"),
        "[remote \"origin\"]\n\turl = git@github.com:SocketDev/socket-patch.git\n",
    )
    .unwrap();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/x@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-zz",
            &["CVE-ZZ"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args(["vex", "--cwd", cwd.to_str().unwrap(), "--no-verify"])
        .output()
        .expect("invoke vex");
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        doc["statements"][0]["products"][0]["@id"],
        "pkg:github/SocketDev/socket-patch"
    );
}

#[test]
fn auto_detect_uses_package_json() {
    // When --product is omitted the binary reads `package.json` for the
    // product PURL. We don't lay down node_modules so we pair this with
    // --no-verify.
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    std::fs::write(
        cwd.join("package.json"),
        r#"{"name":"my-app","version":"7.7.7"}"#,
    )
    .unwrap();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/x@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-z",
            &["CVE-Z"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args(["vex", "--cwd", cwd.to_str().unwrap(), "--no-verify"])
        .output()
        .expect("invoke vex");
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        doc["statements"][0]["products"][0]["@id"],
        "pkg:npm/my-app@7.7.7"
    );
}

/// #1547: a `pyproject.toml` product carries the PEP 503 name, as SBOMs
/// and this document's own pypi components do; OpenVEX consumers match
/// products by exact purl, so `pkg:pypi/My_Service@…` matched nothing.
#[test]
fn auto_detect_pyproject_uses_canonical_pypi_name() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    std::fs::write(
        cwd.join("pyproject.toml"),
        "[project]\nname = \"My_Service\"\nversion = \"1.2.0\"\n\n[tool.poetry]\npackage-mode = false\n",
    )
    .unwrap();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:pypi/six@1.16.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "six.py",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-z",
            &["CVE-Z"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args(["vex", "--cwd", cwd.to_str().unwrap(), "--no-verify"])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        doc["statements"][0]["products"][0]["@id"],
        "pkg:pypi/my-service@1.2.0"
    );
}

/// #1589: the product version is the PEP 440 normalized one that uv.lock,
/// the built wheel and SBOMs record, through `[project]` and
/// `[tool.poetry]` alike.
#[test]
fn auto_detect_pyproject_normalizes_pep440_version() {
    for (pyproject, product) in [
        (
            "[project]\nname = \"My_Service\"\nversion = \"1.0.0-RC1\"\n",
            "pkg:pypi/my-service@1.0.0rc1",
        ),
        (
            "[tool.poetry]\nname = \"demo-ver\"\nversion = \"1.0.0-beta.1\"\n\n[build-system]\nbuild-backend = \"poetry.core.masonry.api\"\n",
            "pkg:pypi/demo-ver@1.0.0b1",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        std::fs::write(cwd.join("pyproject.toml"), pyproject).unwrap();

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:pypi/six@1.16.0".to_string(),
            make_record(
                "11111111-1111-4111-8111-111111111111",
                "six.py",
                "a".repeat(64).as_str(),
                "b".repeat(64).as_str(),
                "GHSA-z",
                &["CVE-Z"],
            ),
        );
        write_manifest(cwd, &manifest);

        let out = cli()
            .args(["vex", "--cwd", cwd.to_str().unwrap(), "--no-verify"])
            .output()
            .expect("invoke vex");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["statements"][0]["products"][0]["@id"], product);
    }
}

// ──────────────────────────────────────────────────────────────────────
// empty overrides mean "unset"
//
// `--product ""` / `--doc-id ""` is what `--product "$PRODUCT"` collapses
// to when the variable is unset — the everyday CI shape. The env twins
// (`SOCKET_VEX_PRODUCT=` / `SOCKET_VEX_DOC_ID=`) already mean "unset":
// `scrub_empty_env_vars` drops exactly-empty flag vars before clap runs.
// The flags must agree, because the failure is SILENT: `Product::id` is
// `skip_serializing_if = "String::is_empty"`, so a blank product emits a
// product object with no identifier at all, and a blank doc id emits
// `"@id": ""` — both spec-invalid documents, written with exit 0.
// ──────────────────────────────────────────────────────────────────────

/// Fixture for the two tests below: a package.json for product auto-detect
/// plus a one-patch manifest. Returns the PURL auto-detect must produce.
fn scaffold_autodetect_project(cwd: &Path) -> &'static str {
    std::fs::write(
        cwd.join("package.json"),
        r#"{"name":"my-app","version":"7.7.7"}"#,
    )
    .unwrap();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/x@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-empty-override",
            &["CVE-EMPTY"],
        ),
    );
    write_manifest(cwd, &manifest);
    "pkg:npm/my-app@7.7.7"
}

#[test]
fn empty_product_flag_falls_back_to_auto_detect() {
    // Whitespace-only is the same class: `--product " "` would serialize a
    // blank-but-present `@id`, equally unusable downstream.
    for blank in ["", "   "] {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let detected = scaffold_autodetect_project(cwd);

        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--no-verify",
                "--product",
                blank,
            ])
            .output()
            .expect("invoke vex");
        assert!(
            out.status.success(),
            "--product {blank:?} must fall back to auto-detect, not fail. stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let doc: Value = serde_json::from_slice(&out.stdout).expect("VEX JSON on stdout");
        let product = &doc["statements"][0]["products"][0]["@id"];
        assert!(
            product.is_string(),
            "--product {blank:?} must not emit a product with no identifier \
             (an unidentifiable `not_affected` claim): {doc}"
        );
        assert_eq!(
            product, detected,
            "--product {blank:?} must mean \"unset\" and defer to auto-detect, \
             matching the scrubbed SOCKET_VEX_PRODUCT= twin: {doc}"
        );
    }
}

#[test]
fn empty_doc_id_flag_falls_back_to_generated_uuid() {
    for blank in ["", "   "] {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        scaffold_autodetect_project(cwd);

        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--no-verify",
                "--product",
                "pkg:npm/app@1.0.0",
                "--doc-id",
                blank,
            ])
            .output()
            .expect("invoke vex");
        assert!(
            out.status.success(),
            "--doc-id {blank:?} must fall back to a generated id, not fail. stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let doc: Value = serde_json::from_slice(&out.stdout).expect("VEX JSON on stdout");
        let id = doc["@id"]
            .as_str()
            .expect("document @id is a required field");
        assert!(
            id.starts_with("urn:uuid:") && id.len() > "urn:uuid:".len(),
            "--doc-id {blank:?} must mean \"unset\" and generate a random urn:uuid, \
             matching the scrubbed SOCKET_VEX_DOC_ID= twin; got {id:?}"
        );
    }
}

/// `--product` and `--doc-id` are checked trimmed, so they are emitted
/// trimmed: `--doc-id " urn:x "` must not write an `@id` no consumer can
/// match by its IRI.
#[test]
fn product_and_doc_id_overrides_are_emitted_trimmed() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    scaffold_autodetect_project(cwd);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--product",
            "  pkg:npm/app@1.0.0\t",
            "--doc-id",
            " urn:uuid:fixed-test-id  ",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("VEX JSON on stdout");
    assert_eq!(doc["@id"], "urn:uuid:fixed-test-id", "{doc}");
    assert_eq!(
        doc["statements"][0]["products"][0]["@id"], "pkg:npm/app@1.0.0",
        "{doc}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("is neither a PURL") && !stderr.contains("not an absolute IRI"),
        "trimmed overrides with a scheme must not warn: {stderr}"
    );
}

/// The document `@id` is spec-typed as an IRI like the product `@id`: an
/// override with no scheme is honored (trimmed) but warned about, on stderr
/// and in the `--json` envelope's `warnings[]`.
#[test]
fn doc_id_override_without_an_iri_scheme_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    scaffold_autodetect_project(cwd);
    let vex_path = cwd.join("out.vex.json");
    let run = |doc_id: &str| {
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--no-verify",
                "--json",
                "--output",
                vex_path.to_str().unwrap(),
                "--product",
                "pkg:npm/app@1.0.0",
                "--doc-id",
                doc_id,
            ])
            .output()
            .expect("invoke vex");
        assert!(
            out.status.success(),
            "a non-IRI doc id is a warning, never a hard reject. stdout:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
        let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
        let doc: Value = serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
        let warned = env["warnings"]
            .as_array()
            .is_some_and(|ws| ws.iter().any(|w| w["code"] == "doc_id_not_iri"));
        (warned, doc["@id"].as_str().unwrap().to_string(), env)
    };

    let (warned, id, env) = run(" not an iri ");
    assert!(warned, "a doc id with no scheme must warn: {env}");
    assert_eq!(id, "not an iri", "honored, trimmed");
    let detail = env["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["code"] == "doc_id_not_iri")
        .unwrap()["detail"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(detail.contains("--doc-id"), "{detail}");

    for ok in ["urn:uuid:fixed-test-id", "https://example.com/vex/1"] {
        let (warned, id, env) = run(ok);
        assert!(!warned, "{ok:?} is an IRI: {env}");
        assert_eq!(id, ok);
    }
}

/// `--no-verify` (or an ambient `SOCKET_VEX_NO_VERIFY=1`) attests an
/// agent-mode patch the default run can show is NOT applied. It stays
/// available, but never silently: the run warns how many statements carry
/// no on-disk verification, and each such statement says so in its
/// `impact_statement`. The default run is unchanged.
#[test]
fn no_verify_discloses_statements_emitted_without_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let nm = cwd.join("node_modules");
    let lay_down = |name: &str, content: &[u8]| {
        let dir = nm.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
        )
        .unwrap();
        std::fs::write(dir.join("index.js"), content).unwrap();
    };
    let patched = b"patched index";
    let original = b"original index";
    lay_down("foo", patched);
    lay_down("bar", original);

    let foo_uuid = "11111111-1111-4111-8111-111111111111";
    let bar_uuid = "22222222-2222-4222-8222-222222222222";
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/foo@1.0.0".to_string(),
        make_record(
            foo_uuid,
            "package/index.js",
            "a".repeat(64).as_str(),
            compute_git_sha256_from_bytes(patched).as_str(),
            "GHSA-foo",
            &["CVE-FOO"],
        ),
    );
    manifest.patches.insert(
        "pkg:npm/bar@1.0.0".to_string(),
        make_record(
            bar_uuid,
            "package/index.js",
            compute_git_sha256_from_bytes(original).as_str(),
            compute_git_sha256_from_bytes(b"what the patch would write").as_str(),
            "GHSA-bar",
            &["CVE-BAR"],
        ),
    );
    write_manifest(cwd, &manifest);

    let vex_path = cwd.join("out.vex.json");
    let run = |no_verify_flag: bool, no_verify_env: bool, json: bool| {
        let mut cmd = cli();
        cmd.args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
            "--doc-id",
            "urn:uuid:fixed-test-id",
            "--output",
            vex_path.to_str().unwrap(),
        ]);
        if no_verify_flag {
            cmd.arg("--no-verify");
        }
        if no_verify_env {
            cmd.env("SOCKET_VEX_NO_VERIFY", "1");
        }
        if json {
            cmd.arg("--json");
        }
        let out = cmd.output().expect("invoke vex");
        assert!(
            out.status.success(),
            "stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
        (out, doc)
    };
    let impacts = |doc: &Value| -> Vec<(String, String)> {
        doc["statements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["vulnerability"]["name"].as_str().unwrap().to_string(),
                    s["impact_statement"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };

    // Default: only the patched package, its impact statement unmarked,
    // and no word about verification.
    let (out, doc) = run(false, false, false);
    assert_eq!(
        impacts(&doc),
        vec![(
            "GHSA-foo".to_string(),
            format!("Patched via Socket patch {foo_uuid}")
        )]
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("on-disk verification"), "{stderr}");

    // The flag and the ambient variable alike: both attested, both marked,
    // one warning naming the count.
    for (flag, env) in [(true, false), (false, true)] {
        let (out, doc) = run(flag, env, false);
        assert_eq!(
            impacts(&doc),
            vec![
                (
                    "GHSA-bar".to_string(),
                    format!("Patched via Socket patch {bar_uuid}; not verified on disk")
                ),
                (
                    "GHSA-foo".to_string(),
                    format!("Patched via Socket patch {foo_uuid}; not verified on disk")
                ),
            ],
            "flag={flag} env={env}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(
                "Warning: 2 of 2 VEX statements were emitted without on-disk verification"
            ),
            "flag={flag} env={env}: {stderr}"
        );
        assert!(stderr.contains("SOCKET_VEX_NO_VERIFY"), "{stderr}");

        let (out, _) = run(flag, env, true);
        let envelope: Value = serde_json::from_slice(&out.stdout).expect("envelope on stdout");
        let warning = envelope["warnings"]
            .as_array()
            .and_then(|ws| ws.iter().find(|w| w["code"] == "vex_not_verified"))
            .unwrap_or_else(|| panic!("expected a vex_not_verified warning: {envelope}"));
        assert!(
            warning["detail"]
                .as_str()
                .unwrap()
                .starts_with("2 of 2 VEX statements were emitted without on-disk verification"),
            "{warning}"
        );
    }
}

// ──────────────────────────────────────────────────────────────────────
// verify-mode tests — lay down patched files on disk and exercise the
// hash-check pipeline. We bypass ecosystem-crawler resolution by writing
// the manifest with PURLs whose npm package layout we control, then
// pointing --cwd at the synthetic node_modules.
// ──────────────────────────────────────────────────────────────────────

#[test]
fn verify_mode_includes_applied_omits_unapplied() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    // Two npm packages — one we'll lay down "patched", one we won't.
    let nm = cwd.join("node_modules");
    let applied_pkg = nm.join("applied-pkg");
    std::fs::create_dir_all(&applied_pkg).unwrap();
    std::fs::write(
        applied_pkg.join("package.json"),
        r#"{"name":"applied-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    let patched_content = b"patched index";
    let after_hash = compute_git_sha256_from_bytes(patched_content);
    std::fs::write(applied_pkg.join("index.js"), patched_content).unwrap();

    let unapplied_pkg = nm.join("unapplied-pkg");
    std::fs::create_dir_all(&unapplied_pkg).unwrap();
    std::fs::write(
        unapplied_pkg.join("package.json"),
        r#"{"name":"unapplied-pkg","version":"2.0.0"}"#,
    )
    .unwrap();
    // No matching file on disk → verify reports file_not_found.

    // Third package: the file IS present, but it still holds the
    // ORIGINAL (un-patched) content — i.e. the patch was never applied.
    // This is the case that distinguishes a real hash check from a
    // presence-only check: an implementation that emitted a statement
    // for any package whose file merely exists would wrongly include
    // this one. Verify-mode must hash the file, see it equals
    // `beforeHash` (not `afterHash`), and omit it as `not_applied`.
    let tampered_pkg = nm.join("tampered-pkg");
    std::fs::create_dir_all(&tampered_pkg).unwrap();
    std::fs::write(
        tampered_pkg.join("package.json"),
        r#"{"name":"tampered-pkg","version":"3.0.0"}"#,
    )
    .unwrap();
    let original_content = b"original un-patched index";
    let before_hash_tampered = compute_git_sha256_from_bytes(original_content);
    // The "patched" content we claim the patch produces, but never write.
    let after_hash_tampered = compute_git_sha256_from_bytes(b"what the patch would write");
    assert_ne!(
        before_hash_tampered, after_hash_tampered,
        "before/after hashes must differ or the scenario is degenerate"
    );
    std::fs::write(tampered_pkg.join("index.js"), original_content).unwrap();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/applied-pkg@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            after_hash.as_str(),
            "GHSA-applied",
            &["CVE-APPLIED"],
        ),
    );
    manifest.patches.insert(
        "pkg:npm/unapplied-pkg@2.0.0".to_string(),
        make_record(
            "22222222-2222-4222-8222-222222222222",
            "package/missing.js",
            "c".repeat(64).as_str(),
            "d".repeat(64).as_str(),
            "GHSA-unapplied",
            &["CVE-UNAPPLIED"],
        ),
    );
    manifest.patches.insert(
        "pkg:npm/tampered-pkg@3.0.0".to_string(),
        make_record(
            "33333333-3333-4333-8333-333333333333",
            "package/index.js",
            before_hash_tampered.as_str(),
            after_hash_tampered.as_str(),
            "GHSA-tampered",
            &["CVE-TAMPERED"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:npm/test-app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "verify mode should succeed when at least one patch verifies. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    let doc: Value = serde_json::from_str(&stdout).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        1,
        "only the patch whose on-disk file hashes to afterHash should appear; \
         the un-applied (file missing) and tampered (file at beforeHash) \
         patches must both be omitted. doc:\n{stdout}"
    );
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-applied");
    // The lone statement's subcomponent must be the genuinely-applied pkg.
    let subs = stmts[0]["products"][0]["subcomponents"].as_array().unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0]["@id"], "pkg:npm/applied-pkg@1.0.0");
    // Neither omitted vuln may leak anywhere into the emitted document.
    assert!(
        !stdout.contains("GHSA-unapplied"),
        "the unapplied patch's vuln must not appear in the VEX doc:\n{stdout}"
    );
    assert!(
        !stdout.contains("GHSA-tampered"),
        "the tampered (file-present-but-unpatched) patch's vuln must not \
         appear in the VEX doc — a presence-only check would wrongly emit \
         it:\n{stdout}"
    );

    // Both omissions must surface on stderr, each with its own human
    // verification reason (the warning format is
    // "Warning: omitting <purl> from VEX: <phrase> (<tag>)").
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "Warning: omitting pkg:npm/unapplied-pkg@2.0.0 from VEX: a patched file is missing \
             (file_not_found)"
        ),
        "stderr should warn that unapplied-pkg was omitted as file_not_found. \
         got: {stderr}"
    );
    assert!(
        stderr.contains(
            "Warning: omitting pkg:npm/tampered-pkg@3.0.0 from VEX: the patched files still hold \
             the original content (not_applied)"
        ),
        "stderr should warn that tampered-pkg was omitted as not_applied — \
         this is what proves the on-disk hash was actually checked. \
         got: {stderr}"
    );

    maybe_validate_with_vexctl(&stdout);
}

/// Lay down `node_modules/<parent>/node_modules/dup-pkg@1.0.0` for every
/// `(parent, index.js bytes)` pair: nested duplicates of ONE `name@version`,
/// the layout a later `npm install` of a new dependent produces.
fn lay_down_nested_dups(cwd: &Path, copies: &[(&str, &[u8])]) {
    for (parent, content) in copies {
        let parent_dir = cwd.join("node_modules").join(parent);
        std::fs::create_dir_all(&parent_dir).unwrap();
        std::fs::write(
            parent_dir.join("package.json"),
            format!(r#"{{"name":"{parent}","version":"1.0.0"}}"#),
        )
        .unwrap();
        let dup = parent_dir.join("node_modules").join("dup-pkg");
        std::fs::create_dir_all(&dup).unwrap();
        std::fs::write(
            dup.join("package.json"),
            r#"{"name":"dup-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(dup.join("index.js"), content).unwrap();
    }
}

/// Regression (#516): an agent record is attested only when EVERY
/// installed copy of its `name@version` is patched. `apply` patches every
/// copy, but `vex` used to hash only the crawler's FIRST copy, so a fresh,
/// unpatched nested copy (added by a later install) was attested
/// `not_affected` whenever the patched copy happened to be crawled first.
/// Both crawl orders must omit the purl; all copies patched attests it.
#[test]
fn verify_mode_requires_every_installed_copy_patched() {
    let patched: &[u8] = b"patched dup index";
    let pristine: &[u8] = b"pristine dup index";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let before_hash = compute_git_sha256_from_bytes(pristine);

    let run = |copies: &[(&str, &[u8])]| {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        lay_down_nested_dups(cwd, copies);
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/dup-pkg@1.0.0".to_string(),
            make_record(
                "44444444-4444-4444-8444-444444444444",
                "package/index.js",
                before_hash.as_str(),
                after_hash.as_str(),
                "GHSA-dup",
                &["CVE-DUP"],
            ),
        );
        write_manifest(cwd, &manifest);
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--product",
                "pkg:npm/test-app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // One copy patched, the other pristine — in both orders, so the
    // verdict cannot depend on which copy the crawler meets first.
    for copies in [
        [("aaa-parent", patched), ("zzz-parent", pristine)],
        [("aaa-parent", pristine), ("zzz-parent", patched)],
    ] {
        let (ok, stdout, stderr) = run(&copies);
        assert!(
            !ok,
            "an unpatched installed copy must keep the purl out of the VEX \
             doc (nothing left to attest → non-zero exit). copies: {:?}\n\
             stdout:\n{stdout}\nstderr:\n{stderr}",
            copies.map(|(p, _)| p)
        );
        assert!(
            !stdout.contains("GHSA-dup"),
            "must not attest while a copy is unpatched:\n{stdout}"
        );
        assert!(
            stderr.contains("Warning: omitting pkg:npm/dup-pkg@1.0.0 from VEX")
                && stderr.contains("(not_applied)"),
            "the omission must name the unpatched copy's not_applied tag. \
             got: {stderr}"
        );
    }

    // Control: every copy patched → attested.
    let (ok, stdout, stderr) = run(&[("aaa-parent", patched), ("zzz-parent", patched)]);
    assert!(ok, "all copies patched must attest. stderr:\n{stderr}");
    let doc: Value = serde_json::from_str(&stdout).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "doc:\n{stdout}");
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-dup");
    assert_eq!(stmts[0]["status"], "not_affected");
}

/// Regressions #603 and #601: the every-copy rule covers store copies
/// too. `apply` patches a package's other store copies (a Deno `_1` copy
/// index, a pnpm peer variant, an npm linked-store entry named after an
/// alias, #852) and a copy bundled inside another
/// package's store entry, so `vex` must hash each of them: one pristine
/// copy omits the purl, and all patched attests it. Each layout has the
/// primary copy linked from the importer, as `deno install`, pnpm and vlt
/// write it.
#[cfg(unix)]
#[test]
fn verify_mode_requires_every_store_copy_patched() {
    let patched: &[u8] = b"patched store index";
    let pristine: &[u8] = b"pristine store index";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let before_hash = compute_git_sha256_from_bytes(pristine);

    // (label, the importer-linked copy, the other copy) — both relative to
    // `node_modules`.
    let layouts = [
        (
            "deno copy index (#603)",
            ".deno/store-pkg@1.0.0/node_modules/store-pkg",
            ".deno/store-pkg@1.0.0_1/node_modules/store-pkg",
        ),
        (
            "pnpm peer variant (#603)",
            ".pnpm/store-pkg@1.0.0(react@17.0.2)/node_modules/store-pkg",
            ".pnpm/store-pkg@1.0.0(react@18.2.0)/node_modules/store-pkg",
        ),
        (
            "vlt bundled copy (#601)",
            ".vlt/~npm~store-pkg@1.0.0/node_modules/store-pkg",
            ".vlt/~npm~bundler@1.0.0/node_modules/bundler/node_modules/store-pkg",
        ),
        (
            "pnpm bundled copy (#601)",
            ".pnpm/store-pkg@1.0.0/node_modules/store-pkg",
            ".pnpm/bundler@1.0.0/node_modules/bundler/node_modules/store-pkg",
        ),
        (
            "npm linked-store alias entry (#852)",
            ".store/store-pkg@1.0.0-iv4j8hdajpqgDc7lVr5hdA/node_modules/store-pkg",
            ".store/sp@1.0.0-NCKE2NXgCY5tgWWRE6qdYA/node_modules/sp",
        ),
    ];

    let run = |primary: &str, other: &str, other_bytes: &[u8]| {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let nm = cwd.join("node_modules");
        for (rel, bytes) in [(primary, patched), (other, other_bytes)] {
            let dir = nm.join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("package.json"),
                r#"{"name":"store-pkg","version":"1.0.0"}"#,
            )
            .unwrap();
            std::fs::write(dir.join("index.js"), bytes).unwrap();
        }
        // A bundled copy's host package, so its store entry is real.
        if let Some(host) = other.split_once("/node_modules/bundler/") {
            let host = nm.join(host.0).join("node_modules/bundler");
            std::fs::write(
                host.join("package.json"),
                r#"{"name":"bundler","version":"1.0.0"}"#,
            )
            .unwrap();
            std::os::unix::fs::symlink(&host, nm.join("bundler")).unwrap();
        }
        std::os::unix::fs::symlink(nm.join(primary), nm.join("store-pkg")).unwrap();

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/store-pkg@1.0.0".to_string(),
            make_record(
                "55555555-5555-4555-8555-555555555555",
                "package/index.js",
                before_hash.as_str(),
                after_hash.as_str(),
                "GHSA-store",
                &["CVE-STORE"],
            ),
        );
        write_manifest(cwd, &manifest);
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--product",
                "pkg:npm/test-app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    for (label, primary, other) in layouts {
        let (ok, stdout, stderr) = run(primary, other, pristine);
        assert!(
            !ok && !stdout.contains("GHSA-store"),
            "{label}: an unpatched store copy must keep the purl out of the \
             VEX doc.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("Warning: omitting pkg:npm/store-pkg@1.0.0 from VEX")
                && stderr.contains("(not_applied)"),
            "{label}: the omission must carry not_applied. got: {stderr}"
        );

        // Control: every copy patched → attested.
        let (ok, stdout, stderr) = run(primary, other, patched);
        assert!(
            ok,
            "{label}: all copies patched must attest. stderr:\n{stderr}"
        );
        let doc: Value = serde_json::from_str(&stdout).unwrap();
        let stmts = doc["statements"].as_array().unwrap();
        assert_eq!(stmts.len(), 1, "{label}: doc:\n{stdout}");
        assert_eq!(stmts[0]["status"], "not_affected", "{label}");
    }
}

/// Regression (#356): an npm alias install (`node_modules/lp` holding the
/// real `dup-pkg@1.0.0`) is an installed copy of `pkg:npm/dup-pkg@1.0.0`.
/// `vex` used to verify only `node_modules/dup-pkg`, so it attested the
/// purl while the alias copy that `require('lp')` loads was unpatched.
#[test]
fn verify_mode_requires_npm_alias_copies_patched() {
    let patched: &[u8] = b"patched dup index";
    let pristine: &[u8] = b"pristine dup index";
    let after_hash = compute_git_sha256_from_bytes(patched);
    let before_hash = compute_git_sha256_from_bytes(pristine);

    let run = |copies: &[(&str, &[u8])]| {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        for (dir, content) in copies {
            let copy = cwd.join("node_modules").join(dir);
            std::fs::create_dir_all(&copy).unwrap();
            std::fs::write(
                copy.join("package.json"),
                r#"{"name":"dup-pkg","version":"1.0.0"}"#,
            )
            .unwrap();
            std::fs::write(copy.join("index.js"), content).unwrap();
        }
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/dup-pkg@1.0.0".to_string(),
            make_record(
                "44444444-4444-4444-8444-444444444444",
                "package/index.js",
                before_hash.as_str(),
                after_hash.as_str(),
                "GHSA-dup",
                &["CVE-DUP"],
            ),
        );
        write_manifest(cwd, &manifest);
        let out = cli()
            .args([
                "vex",
                "--cwd",
                cwd.to_str().unwrap(),
                "--product",
                "pkg:npm/test-app@1.0.0",
            ])
            .output()
            .expect("invoke vex");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // The plain copy is patched, an alias copy (plain or scoped) is not.
    for alias in ["lp", "@x/dp"] {
        let (ok, stdout, stderr) = run(&[("dup-pkg", patched), (alias, pristine)]);
        assert!(
            !ok && !stdout.contains("GHSA-dup"),
            "an unpatched alias copy ({alias}) must keep the purl out of the \
             VEX doc.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("Warning: omitting pkg:npm/dup-pkg@1.0.0 from VEX")
                && stderr.contains("(not_applied)"),
            "the omission must name the unpatched alias copy. got: {stderr}"
        );
    }

    // Control: alias-only and plain + alias, every copy patched → attested.
    for copies in [
        vec![("lp", patched)],
        vec![("dup-pkg", patched), ("lp", patched)],
    ] {
        let (ok, stdout, stderr) = run(&copies);
        assert!(ok, "all copies patched must attest. stderr:\n{stderr}");
        let doc: Value = serde_json::from_str(&stdout).unwrap();
        let stmts = doc["statements"].as_array().unwrap();
        assert_eq!(stmts.len(), 1, "doc:\n{stdout}");
        assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-dup");
        assert_eq!(stmts[0]["status"], "not_affected");
    }
}

#[test]
fn verify_mode_all_failed_exits_non_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/ghost@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-ghost",
            &["CVE-GHOST"],
        ),
    );
    write_manifest(cwd, &manifest);

    // No node_modules, no package directory — ecosystem dispatch returns
    // empty map, every patch lands in `failed` → no statements → exit 1.
    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    // All patches failed verification → soft "nothing to attest" → exit 1.
    assert_eq!(
        out.status.code(),
        Some(1),
        "all-failed verify must exit 1 (no_applicable_patches). stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("No applied patches"), "got: {stderr}");
    // The single ghost patch must be reported as omitted (it was found
    // in neither node_modules nor a package dir → package_not_found).
    assert!(
        stderr.contains("ghost") && stderr.contains("package_not_found"),
        "stderr should name the omitted ghost patch and its reason. got: {stderr}"
    );
}

// ──────────────────────────────────────────────────────────────────────
// Release-variant verify-mode regression — PyPI manifests key patches by
// *qualified* PURLs (`?artifact_id=`), but the crawler only knows the base
// PURL. `vex` must resolve package paths with the qualified-aware
// (rollback) dispatcher, exactly like `get`/`rollback` do; otherwise every
// PyPI/Gem/Maven patch is silently dropped from the VEX doc as
// `package_not_found`. We drive the PyPI crawler at a synthetic
// `site-packages` via `--global-prefix` to keep the test offline.
// ──────────────────────────────────────────────────────────────────────

#[test]
fn verify_mode_resolves_qualified_pypi_purl() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    // Synthetic site-packages with a dist-info the crawler can read.
    let site_packages = cwd.join("site-packages");
    let dist_info = site_packages.join("examplepkg-1.2.3.dist-info");
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.1\nName: examplepkg\nVersion: 1.2.3\n\n",
    )
    .unwrap();

    // Lay the patched file at the package root (file_name strips the
    // leading `package/` segment, so this lands at site-packages/mod.py).
    let patched = b"patched python module";
    let after_hash = compute_git_sha256_from_bytes(patched);
    std::fs::write(site_packages.join("mod.py"), patched).unwrap();

    // Manifest keyed by a *qualified* PyPI PURL, as `get` / `scan --mode agent` write
    // for release-variant ecosystems.
    let qualified_purl = "pkg:pypi/examplepkg@1.2.3?artifact_id=sdist";
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        qualified_purl.to_string(),
        make_record(
            "33333333-3333-4333-8333-333333333333",
            "package/mod.py",
            "a".repeat(64).as_str(),
            after_hash.as_str(),
            "GHSA-pypi-variant",
            &["CVE-2024-PYPI"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            site_packages.to_str().unwrap(),
            "--ecosystems",
            "pypi",
            "--product",
            "pkg:pypi/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "qualified PyPI patch must verify and emit a statement. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        1,
        "the qualified PyPI patch must not be dropped as package_not_found"
    );
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-pypi-variant");
    // The subcomponent retains the fully-qualified manifest PURL.
    let subs = stmts[0]["products"][0]["subcomponents"].as_array().unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0]["@id"], qualified_purl);

    maybe_validate_with_vexctl(&String::from_utf8_lossy(&out.stdout));
}

// ──────────────────────────────────────────────────────────────────────
// JSON-envelope partial-failure regression — verify mode where SOME
// patches verify and some don't. The doc is still generated (so the run
// succeeds, exit 0), but the envelope must report `partialFailure` and
// carry one `verified` event per applied subcomponent plus one `skipped`
// event (with the routing reason in `errorCode`) per omitted patch. This
// is the `--json` twin of `verify_mode_includes_applied_omits_unapplied`,
// which only exercised the human/stdout-doc path.
// ──────────────────────────────────────────────────────────────────────

#[test]
fn json_envelope_partial_failure_on_mixed_verify() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    // One npm package laid down "patched" (file hashes to afterHash) and
    // one whose file is absent (verify reports file_not_found).
    let nm = cwd.join("node_modules");
    let applied_pkg = nm.join("applied-pkg");
    std::fs::create_dir_all(&applied_pkg).unwrap();
    std::fs::write(
        applied_pkg.join("package.json"),
        r#"{"name":"applied-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    let patched_content = b"patched index";
    let after_hash = compute_git_sha256_from_bytes(patched_content);
    std::fs::write(applied_pkg.join("index.js"), patched_content).unwrap();

    let unapplied_pkg = nm.join("unapplied-pkg");
    std::fs::create_dir_all(&unapplied_pkg).unwrap();
    std::fs::write(
        unapplied_pkg.join("package.json"),
        r#"{"name":"unapplied-pkg","version":"2.0.0"}"#,
    )
    .unwrap();
    // No matching file on disk → verify reports file_not_found.

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/applied-pkg@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            after_hash.as_str(),
            "GHSA-applied",
            &["CVE-APPLIED"],
        ),
    );
    manifest.patches.insert(
        "pkg:npm/unapplied-pkg@2.0.0".to_string(),
        make_record(
            "22222222-2222-4222-8222-222222222222",
            "package/missing.js",
            "c".repeat(64).as_str(),
            "d".repeat(64).as_str(),
            "GHSA-unapplied",
            &["CVE-UNAPPLIED"],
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
            "pkg:npm/test-app@1.0.0",
        ])
        .output()
        .expect("invoke vex");

    // The document was generated (one patch verified), so the run is a
    // success at the process level — exit 0 — even though one patch was
    // omitted. The omission surfaces in the envelope, not the exit code.
    assert_eq!(
        out.status.code(),
        Some(0),
        "a partial verify (≥1 applied) must still exit 0. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON on stdout");
    assert_eq!(env["command"], "vex");
    assert_eq!(
        env["status"], "partialFailure",
        "mixed verify must report partialFailure, not success. env:\n{env}"
    );
    assert_eq!(env["summary"]["verified"], 1, "one applied subcomponent");
    assert_eq!(env["summary"]["skipped"], 1, "one omitted patch");

    let events = env["events"].as_array().unwrap();
    // The applied patch surfaces as a `verified` event keyed by its PURL.
    assert!(
        events
            .iter()
            .any(|e| e["action"] == "verified" && e["purl"] == "pkg:npm/applied-pkg@1.0.0"),
        "expected a verified event for the applied package. events:\n{events:#?}"
    );
    // The omitted patch surfaces as a `skipped` event whose `errorCode`
    // carries the verification reason tag (NOT the human message — the
    // tag is what programmatic consumers route on).
    let skipped = events
        .iter()
        .find(|e| e["action"] == "skipped" && e["purl"] == "pkg:npm/unapplied-pkg@2.0.0")
        .expect("expected a skipped event for the unapplied package");
    assert_eq!(
        skipped["errorCode"], "file_not_found",
        "the skip reason tag must land in errorCode for routing. event:\n{skipped}"
    );

    // The VEX document at --output carries only the applied patch.
    let vex_text = std::fs::read_to_string(&vex_path).unwrap();
    let doc: Value = serde_json::from_str(&vex_text).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        1,
        "only the applied patch is attested. doc:\n{vex_text}"
    );
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-applied");
    assert!(
        !vex_text.contains("GHSA-unapplied"),
        "the omitted patch's vuln must not leak into the doc:\n{vex_text}"
    );
    maybe_validate_with_vexctl(&vex_text);
}

// ──────────────────────────────────────────────────────────────────────
// `--compact` output shape — the flag selects `serde_json::to_string`
// (single line, no inter-token whitespace) over `to_string_pretty`. Pin
// the actual on-the-wire shape so a flipped branch (compact ⇄ pretty) is
// caught; no other test exercises `--compact`.
// ──────────────────────────────────────────────────────────────────────

#[test]
fn compact_flag_emits_single_line_json() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/lodash@4.17.20".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-aaaa-bbbb-cccc",
            &["CVE-2024-1111"],
        ),
    );
    write_manifest(cwd, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--compact",
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "compact vex must succeed. stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).unwrap();
    // The document is the only thing on stdout. Compact serialization is
    // a single line: after trimming the trailing newline from `println!`,
    // there must be no interior newline and no `": "`/`",\n"` pretty
    // spacing. A pretty (default) doc would span many lines.
    let trimmed = stdout.trim_end_matches('\n');
    assert!(
        !trimmed.contains('\n'),
        "compact output must be a single line, got multi-line:\n{stdout}"
    );
    assert!(
        !trimmed.contains("\n  "),
        "compact output must not carry pretty-print indentation"
    );
    // It must still be valid OpenVEX with the expected statement.
    let doc: Value = serde_json::from_str(trimmed).expect("compact output must be valid JSON");
    assert_eq!(doc["@context"], "https://openvex.dev/ns/v0.2.0");
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1);
    assert_eq!(stmts[0]["vulnerability"]["name"], "GHSA-aaaa-bbbb-cccc");

    // Control: the SAME inputs without --compact span multiple lines, so
    // the single-line assertion above is discriminating (not vacuous).
    let pretty = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .output()
        .expect("invoke vex");
    let pretty_stdout = String::from_utf8(pretty.stdout).unwrap();
    assert!(
        pretty_stdout.trim_end_matches('\n').contains('\n'),
        "pretty (default) output should be multi-line — control for the compact assertion"
    );
}

// ──────────────────────────────────────────────────────────────────────
// vexctl integration (run only when the binary is on PATH)
// ──────────────────────────────────────────────────────────────────────

/// `vex --output /dev/stdout > vex.json`: the document reaches the file the
/// shell redirected stdout to, through the caller's own descriptor.
/// `/dev/stdout` is written in place, never staged and renamed over the
/// descriptor's target, which would leave the caller's open file without
/// the document (review on #1262). Read through a kept handle, not the
/// path, so a rename shows. The human summary line also goes to fd 1 and
/// overwrites the head of the document, as on `main`; only the body is
/// asserted.
#[cfg(unix)]
#[test]
fn output_to_dev_stdout_reaches_the_redirected_file() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/x@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-zzzz",
            &["CVE-9999"],
        ),
    );
    write_manifest(cwd, &manifest);
    use std::io::{Read as _, Seek as _};
    let captured = cwd.join("captured.vex.json");
    let stdout = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&captured)
        .unwrap();
    let mut kept = stdout.try_clone().unwrap();
    let out = cli()
        .args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--output",
            "/dev/stdout",
            "--product",
            "pkg:npm/app@1.0.0",
        ])
        .stdout(stdout)
        .output()
        .expect("invoke vex");
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut text = String::new();
    kept.rewind().unwrap();
    kept.read_to_string(&mut text).unwrap();
    assert!(
        text.contains("\"author\": \"Socket\"") && text.contains("GHSA-zzzz"),
        "the redirected file must hold the document; got {text:?}"
    );
    let stages = std::fs::read_dir(cwd)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".socket-stage-")
        })
        .count();
    assert_eq!(stages, 0);
}

/// A write that fails part-way (here `EFBIG` from `RLIMIT_FSIZE`, the
/// same short write a full disk gives) never leaves a prefix of the new
/// document at `--output`. The document is staged beside the destination
/// and renamed into place, so the previous document survives the failed
/// write and the failure cleanup then removes it: the path holds no file,
/// never a truncated OpenVEX header (#1144). On `main` the in-place write
/// left the first 512 bytes, which the cleanup cannot parse and kept.
#[cfg(unix)]
#[test]
fn failed_output_write_leaves_no_partial_document() {
    use std::os::unix::process::CommandExt as _;
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let vex_path = cwd.join("out.vex.json");
    let run = |limit: Option<u64>| {
        let mut cmd = cli();
        cmd.args([
            "vex",
            "--cwd",
            cwd.to_str().unwrap(),
            "--no-verify",
            "--json",
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:npm/app@1.0.0",
        ]);
        if let Some(limit) = limit {
            // The limit also caps a coverage build's exit-time `.profraw`
            // write, and a truncated profile fails the coverage merge: send
            // this run's profile to a device, which the limit does not cover.
            cmd.env("LLVM_PROFILE_FILE", "/dev/null");
            // SAFETY: only async-signal-safe libc calls between fork and exec.
            unsafe {
                cmd.pre_exec(move || {
                    libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                    let lim = libc::rlimit {
                        rlim_cur: limit as libc::rlim_t,
                        rlim_max: limit as libc::rlim_t,
                    };
                    if libc::setrlimit(libc::RLIMIT_FSIZE, &lim) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        cmd.output().expect("invoke vex")
    };

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        "pkg:npm/x@1.0.0".to_string(),
        make_record(
            "11111111-1111-4111-8111-111111111111",
            "package/index.js",
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            "GHSA-zzzz",
            &["CVE-9999"],
        ),
    );
    write_manifest(cwd, &manifest);
    assert!(run(None).status.success());
    let first: Value = serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
    assert_eq!(first["statements"].as_array().unwrap().len(), 1);

    for i in 0..30 {
        manifest.patches.insert(
            format!("pkg:npm/dep{i}@1.0.0"),
            make_record(
                &format!("22222222-2222-4222-8222-{i:012}"),
                "package/index.js",
                "c".repeat(64).as_str(),
                "d".repeat(64).as_str(),
                &format!("GHSA-dep{i}"),
                &["CVE-2024-0001"],
            ),
        );
    }
    write_manifest(cwd, &manifest);
    let out = run(Some(512));
    assert!(!out.status.success(), "the write must fail under the limit");
    let env: Value = serde_json::from_slice(&out.stdout).expect("envelope JSON");
    assert_eq!(env["error"]["code"], "write_failed", "{env}");

    match std::fs::read(&vex_path) {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound),
        Ok(bytes) => panic!(
            "a failed write left {} bytes at --output: {:?}",
            bytes.len(),
            String::from_utf8_lossy(&bytes[..bytes.len().min(80)])
        ),
    }
    let names: Vec<String> = std::fs::read_dir(cwd)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".socket-stage-"))
        .collect();
    assert!(names.is_empty(), "stage litter {names:?}");
}

/// Pipe the VEX text through `vexctl` if it's on `PATH`. CI installs
/// vexctl before the test step so the validation actually runs there;
/// local devs without Go see a skip message instead of a failure.
///
/// `vexctl merge --files=<path>` loads, parses, and re-emits the
/// document. vexctl does not yet expose a dedicated `validate`
/// subcommand at v0.3.x, but a successful merge of a single file is
/// the canonical proof that the input parses cleanly against the
/// OpenVEX schema (`list` requires a selector argument, `filter`
/// requires a query expression — merge is the only no-arg parse gate).
fn maybe_validate_with_vexctl(vex_text: &str) {
    let Some(vexctl) = find_vexctl_on_path() else {
        eprintln!("(skipping vexctl validation — binary not on PATH)");
        return;
    };
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), vex_text).unwrap();

    let out = Command::new(&vexctl)
        .args(["merge", tmp.path().to_str().unwrap()])
        .output()
        .expect("spawn vexctl");
    assert!(
        out.status.success(),
        "vexctl rejected the document.\nstderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    // Sanity: the merge output must itself be valid OpenVEX JSON.
    let _: Value =
        serde_json::from_slice(&out.stdout).expect("vexctl merge output must be valid JSON");
}

/// Stdlib-only `PATH` lookup for `vexctl`. Returns `None` if missing.
fn find_vexctl_on_path() -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for entry in std::env::split_paths(&path) {
        let candidate = entry.join("vexctl");
        if candidate.is_file() {
            return Some(candidate);
        }
        let with_exe = entry.join("vexctl.exe");
        if with_exe.is_file() {
            return Some(with_exe);
        }
    }
    None
}

// ──────────────────────────────────────────────────────────────────────
// Cargo: verify the copy the build consumes (#506)
// ──────────────────────────────────────────────────────────────────────

/// Run verify-mode `vex` over an agent record for `cfg-if 1.0.4` whose
/// crates.io copy in the registry cache IS patched, in a project that
/// takes the crate the way `shape` says. Returns (success, stdout, stderr).
fn vex_over_patched_registry_copy(shape: cargo_lock_source::Shape) -> (bool, String, String) {
    use cargo_lock_source::{stage_registry_copy, write_project, AFTER, BEFORE, PURL};
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    write_project(&project, shape);
    let cargo_home = tmp.path().join("cargo-home");
    stage_registry_copy(&cargo_home, AFTER);

    let mut manifest = PatchManifest::new();
    manifest.patches.insert(
        PURL.to_string(),
        make_record(
            "50650650-0000-4000-8000-000000000506",
            "package/src/lib.rs",
            compute_git_sha256_from_bytes(BEFORE).as_str(),
            compute_git_sha256_from_bytes(AFTER).as_str(),
            "GHSA-cfg-if-506",
            &["CVE-2024-506"],
        ),
    );
    write_manifest(&project, &manifest);

    let out = cli()
        .args([
            "vex",
            "--cwd",
            project.to_str().unwrap(),
            "--product",
            "pkg:cargo/app@0.1.0",
        ])
        .env("CARGO_HOME", &cargo_home)
        .output()
        .expect("invoke vex");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Control: a crate the lock takes from crates.io is attested from its
/// patched registry copy.
#[test]
fn verify_mode_attests_registry_sourced_cargo_crate() {
    let (ok, stdout, stderr) = vex_over_patched_registry_copy(cargo_lock_source::Shape::Registry);
    assert!(ok, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("GHSA-cfg-if-506") && stdout.contains(cargo_lock_source::PURL),
        "the registry copy is the one the build consumes:\n{stdout}"
    );
}

/// #506: when `Cargo.lock` resolves the crate to a `[patch.crates-io]`
/// path (in `Cargo.toml` or `.cargo/config.toml`), a git or a path source,
/// or a `[replace]` entry (a registry entry whose `replace` names the copy), cargo
/// never builds the registry copy, so its patched bytes attest nothing.
#[test]
fn verify_mode_does_not_attest_cargo_crate_overridden_away_from_registry() {
    use cargo_lock_source::Shape;
    for shape in [
        Shape::ManifestPatch,
        Shape::ConfigPatch,
        Shape::GitDependency,
        Shape::PathDependency,
        Shape::Replace,
    ] {
        let (ok, stdout, stderr) = vex_over_patched_registry_copy(shape);
        assert!(
            !stdout.contains("GHSA-cfg-if-506"),
            "{shape:?}: must not attest a crate the build takes from elsewhere:\n\
             {stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !ok,
            "{shape:?}: nothing left to attest is a non-zero exit:\n{stderr}"
        );
    }
}
