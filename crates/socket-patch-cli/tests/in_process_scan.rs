//! In-process e2e tests for the `scan` subcommand.
//!
//! Calls `socket_patch_cli::commands::scan::run` directly so coverage
//! is fully instrumented. Mocks the API via wiremock. Hits every flag
//! combination that the subprocess-based tests don't explicitly
//! exercise (non-JSON paths, --mode agent without --prune, --prune without
//! --mode agent, --batch-size variations).

use std::path::Path;

use serial_test::serial;
use socket_patch_cli::commands::scan::{run, ScanArgs};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Keeps the machine's Coursier / Ivy caches out of a Maven test that pins
/// the exact batch traffic (a JVM project's crawl also reaches them):
/// `HOME` points at an empty directory and the variables naming a cache
/// are unset until drop, which restores them. Only inside `#[serial]`
/// tests.
struct NoJvmCaches {
    _home: tempfile::TempDir,
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl NoJvmCaches {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let keys = [
            "HOME",
            "USERPROFILE",
            "XDG_CACHE_HOME",
            "LOCALAPPDATA",
            "COURSIER_CACHE",
            "SBT_OPTS",
            "JAVA_OPTS",
        ];
        let saved = keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
        for key in keys {
            std::env::remove_var(key);
        }
        std::env::set_var("HOME", home.path());
        std::env::set_var("USERPROFILE", home.path());
        Self { _home: home, saved }
    }
}

impl Drop for NoJvmCaches {
    fn drop(&mut self) {
        for (key, value) in &self.saved {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

const ORG: &str = "test-org";
const PURL: &str = "pkg:npm/in-proc-scan@1.0.0";
const UUID: &str = "11111111-1111-4111-8111-111111111111";

fn default_args(cwd: &Path) -> ScanArgs {
    ScanArgs {
        socket_yml: Default::default(),
        paths: Vec::new(),
        packages: Vec::new(),
        common: socket_patch_cli::args::GlobalArgs {
            cwd: cwd.to_path_buf(),
            org: Some(ORG.to_string()),
            json: true,
            yes: true,
            global: false,
            global_prefix: None,
            api_token: Some("fake".to_string()),
            ecosystems: None,
            dry_run: false,
            ..socket_patch_cli::args::GlobalArgs::default()
        },
        batch_size: Some(100),
        prune: false,
        sync: false,
        mode: None,
        all_releases: false,
        vex: Default::default(),
        rollout: Default::default(),
    }
}

fn write_root_package_json(root: &Path) {
    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "in-proc-scan-test", "version": "0.0.0" }"#,
    )
    .unwrap();
}

fn write_npm_package(root: &Path, name: &str, version: &str) {
    let pkg = root.join("node_modules").join(name);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{ "name": "{name}", "version": "{version}" }}"#),
    )
    .unwrap();
}

/// Lay down a locally-installed RubyGem the gem crawler discovers in
/// `vendor/bundle/ruby/*/gems/<name>-<version>/` (a `lib/` dir makes it
/// verify as a real gem). Used to install a *second*-ecosystem package
/// alongside npm so `--ecosystems npm` filtering can be exercised.
fn write_gem_package(root: &Path, name: &str, version: &str) {
    let gem = root
        .join("vendor/bundle/ruby/3.0.0/gems")
        .join(format!("{name}-{version}"));
    std::fs::create_dir_all(gem.join("lib")).unwrap();
}

async fn mock_batch_empty(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [], "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
}

async fn mock_batch_one(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{
                "purl": PURL,
                "patches": [{
                    "uuid": UUID, "purl": PURL,
                    "tier": "free", "cveIds": [], "ghsaIds": [],
                    "severity": "high", "title": "in-proc fixture"
                }]
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
}

async fn mock_by_package(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": [{
                "uuid": UUID, "purl": PURL,
                "publishedAt": "2024-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free",
                "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
}

async fn mock_view_with_blob(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "uuid": UUID,
            "purl": PURL,
            "publishedAt": "2024-01-01T00:00:00Z",
            "files": {
                "package/index.js": {
                    "beforeHash": "0000000000000000000000000000000000000000000000000000000000000000",
                    "afterHash":  "d2802877eb1c2f442d30d18abcb281cb2830875571624544f2f1acb36480997e",
                    "blobContent": "cGF0Y2hlZAo=",
                }
            },
            "vulnerabilities": {},
            "description": "x", "license": "MIT", "tier": "free",
        })))
        .mount(server)
        .await;
}

// --- Request introspection helpers -----------------------------------------
// These let each test assert on the *real* code path: which endpoints the
// scan actually hit, and what PURLs it sent. Asserting only the exit code
// (the original loophole) let a scan that crawled nothing, filtered
// everything out, or short-circuited the API still pass green.

async fn recorded(server: &MockServer) -> Vec<wiremock::Request> {
    server.received_requests().await.unwrap_or_default()
}

fn batch_posts(reqs: &[wiremock::Request]) -> Vec<&wiremock::Request> {
    reqs.iter()
        .filter(|r| format!("{}", r.method) == "POST" && r.url.path().ends_with("/patches/batch"))
        .collect()
}

fn by_package_gets(reqs: &[wiremock::Request]) -> usize {
    reqs.iter()
        .filter(|r| {
            format!("{}", r.method) == "GET" && r.url.path().contains("/patches/by-package/")
        })
        .count()
}

fn view_gets(reqs: &[wiremock::Request], uuid: &str) -> usize {
    reqs.iter()
        .filter(|r| {
            format!("{}", r.method) == "GET"
                && r.url.path().ends_with(&format!("/patches/view/{uuid}"))
        })
        .count()
}

fn req_body(req: &wiremock::Request) -> String {
    String::from_utf8_lossy(&req.body).into_owned()
}

/// Run `scan` with the ambient `VIRTUAL_ENV` scrubbed first.
///
/// `find_local_venv_site_packages` honors `VIRTUAL_ENV` FIRST — an absolute
/// path unrelated to `cwd` — so running this suite from an activated
/// virtualenv (or under direnv auto-activation) injected the shell's venv
/// packages into every scan: 5 of 17 tests went red (extra pypi purls broke
/// the "no batch POST" / exact-post-count oracles). Same fix as
/// `in_process_python_envs.rs::scan_scrubbed`. Tests are `#[serial]`, so the
/// scrub cannot race another test; `scan_ignores_ambient_virtual_env` is the
/// mutation guard that goes red if this scrub is removed.
async fn run_scrubbed(args: ScanArgs) -> i32 {
    std::env::remove_var("VIRTUAL_ENV");
    run(args).await
}

// ---------------------------------------------------------------------------
// Discovery — default (hosted) --json mode
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_empty_project_json() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());

    assert_eq!(run_scrubbed(args).await, 0);
    // An empty project crawls zero packages, so the batch API must never
    // be queried. (Asserting only exit 0 would also pass if the crawler
    // silently found nothing on a *non-empty* project.)
    let reqs = recorded(&server).await;
    assert!(
        batch_posts(&reqs).is_empty(),
        "empty project must not query the batch API; saw {} POST(s)",
        batch_posts(&reqs).len()
    );
}

#[tokio::test]
#[serial]
async fn scan_installed_package_discovers_patch() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());

    assert_eq!(run_scrubbed(args).await, 0);
    // The installed package must actually be discovered by the crawler and
    // sent to the batch endpoint. Without this, a regression that crawled
    // nothing would still exit 0.
    let reqs = recorded(&server).await;
    let posts = batch_posts(&reqs);
    assert_eq!(posts.len(), 1, "exactly one batch query expected");
    let body = req_body(posts[0]);
    assert!(
        body.contains(PURL),
        "batch request must carry the discovered purl {PURL}; body was: {body}"
    );
}

// ---------------------------------------------------------------------------
// --mode agent (without --prune)
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_apply_dry_run_does_not_write() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    mock_by_package(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Agent);
    args.common.dry_run = true;

    assert_eq!(run_scrubbed(args).await, 0);
    assert!(
        !tmp.path().join(".socket/manifest.json").exists(),
        "dry-run must not write manifest"
    );
    assert!(
        !tmp.path().join(".socket/blobs").exists(),
        "dry-run must not download/write any blobs"
    );
    // Prove the apply path was actually entered (not short-circuited before
    // --mode agent did anything): a dry-run --mode agent still fetches patch details
    // via the by-package endpoint to synthesize the preview.
    let reqs = recorded(&server).await;
    assert!(
        batch_posts(&reqs).len() == 1 && by_package_gets(&reqs) >= 1,
        "dry-run --mode agent must query batch + patch details; \
         batch={}, by_package={}",
        batch_posts(&reqs).len(),
        by_package_gets(&reqs),
    );
}

#[tokio::test]
#[serial]
async fn scan_apply_wet_writes_manifest_and_blob() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    mock_by_package(&server).await;
    mock_view_with_blob(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Agent);

    let code = run_scrubbed(args).await;
    // Apply over our handcrafted node_modules deterministically reports
    // partial_failure (exit 1): the on-disk "package/index.js" doesn't
    // match the fixture's beforeHash, so the patch can't be applied. The
    // download stage still ran, though — that's what we verify.
    assert_eq!(
        code, 1,
        "apply over a hash-mismatched file must partial-fail"
    );

    // The view endpoint (which carries the blob) must have been hit.
    let reqs = recorded(&server).await;
    assert_eq!(
        view_gets(&reqs, UUID),
        1,
        "apply must fetch the patch view (blob source) exactly once"
    );

    // Manifest written and records the patched package.
    let manifest_path = tmp.path().join(".socket/manifest.json");
    assert!(manifest_path.exists(), "apply must write the manifest");
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert!(
        manifest["patches"].get(PURL).is_some(),
        "manifest must contain a patch record for {PURL}; got {manifest}"
    );

    // The after-blob was decoded from base64 and written verbatim. The
    // fixture's blobContent "cGF0Y2hlZAo=" decodes to exactly "patched\n";
    // asserting the bytes (not just existence) catches a regression that
    // wrote an empty/garbled blob.
    let after_hash = "d2802877eb1c2f442d30d18abcb281cb2830875571624544f2f1acb36480997e";
    let blob = tmp.path().join(".socket/blobs").join(after_hash);
    assert!(blob.exists(), "after-blob must be written");
    assert_eq!(
        std::fs::read(&blob).unwrap(),
        b"patched\n",
        "blob bytes must be the base64-decoded fixture content"
    );
}

// ---------------------------------------------------------------------------
// Multi-patch packages — which patch scan resolves to
// ---------------------------------------------------------------------------

/// Second patch UUID for the multi-patch fixtures. Deliberately sorts
/// *after* `UUID` lexicographically, so a test that passes because of the
/// uuid tiebreak rather than the severity ranking would still name `UUID`.
const UUID_LOW: &str = "22222222-2222-4222-8222-222222222222";

/// A package with two available patches: a freshly-published merged `low`
/// and an older single-advisory `critical`. `paid` toggles
/// `canAccessPaidPatches`, which selects between `select_patches`' paid
/// auto-select branch and its free-tier
/// `--yes` auto-select (scan never prompts).
///
/// Severity must beat both advisory count and recency.
async fn mock_two_patches(server: &MockServer, paid: bool) {
    let low = serde_json::json!({
        "uuid": UUID_LOW, "purl": PURL, "tier": "free",
        // Uppercase severity + RFC 2822 date, exactly as production emits
        // them (verified against patches-api.socket.dev).
        "cveIds": [], "ghsaIds": ["GHSA-low0-low0-low0", "GHSA-low1-low1-low1"],
        "severity": "LOW", "title": "low sev",
        "publishedAt": "Mon, 03 Aug 2026 20:23:06 GMT",
    });
    let critical = serde_json::json!({
        "uuid": UUID, "purl": PURL, "tier": "free",
        "cveIds": [], "ghsaIds": ["GHSA-crit-crit-crit"],
        "severity": "CRITICAL", "title": "critical sev",
        "publishedAt": "Wed, 01 Jan 2025 00:00:00 GMT",
    });
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            // Listed newest-first, so a `.first()` / date-sort pick would
            // take the WRONG patch.
            "packages": [{ "purl": PURL, "patches": [low, critical] }],
            "canAccessPaidPatches": paid,
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": [
                {
                    "uuid": UUID_LOW, "purl": PURL,
                    "publishedAt": "Mon, 03 Aug 2026 20:23:06 GMT",
                    "description": "low", "license": "MIT", "tier": "free",
                    "vulnerabilities": {
                        "GHSA-low0-low0-low0": {
                            "cves": [], "summary": "s", "severity": "LOW", "description": "d"
                        },
                        "GHSA-low1-low1-low1": {
                            "cves": [], "summary": "s", "severity": "LOW", "description": "d"
                        }
                    }
                },
                {
                    "uuid": UUID, "purl": PURL,
                    "publishedAt": "Wed, 01 Jan 2025 00:00:00 GMT",
                    "description": "critical", "license": "MIT", "tier": "free",
                    "vulnerabilities": { "GHSA-crit-crit-crit": {
                        "cves": [], "summary": "s", "severity": "CRITICAL", "description": "d"
                    }}
                }
            ],
            "canAccessPaidPatches": paid,
        })))
        .mount(server)
        .await;
}

/// The apply path must fetch the CRITICAL patch's view, not the low one.
///
/// Note both severities are spelled uppercase and both dates are RFC 2822,
/// exactly as production emits them — so this also covers the case-folding
/// and the date parse. Applying itself partial-fails (the handcrafted
/// `node_modules` file can't match the fixture's beforeHash), which is
/// beside the point: the assertion is about *which patch was chosen*.
#[tokio::test]
#[serial]
async fn scan_apply_picks_critical_over_more_recent_low_for_paid_user() {
    let server = MockServer::start().await;
    mock_two_patches(&server, true).await;
    mock_view_with_blob(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Agent);

    run_scrubbed(args).await;

    let reqs = recorded(&server).await;
    assert_eq!(
        view_gets(&reqs, UUID),
        1,
        "must fetch the CRITICAL patch's view exactly once"
    );
    assert_eq!(
        view_gets(&reqs, UUID_LOW),
        0,
        "must not fetch the low-severity patch — it lost the ranking"
    );

    let manifest_path = tmp.path().join(".socket/manifest.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert_eq!(
        manifest["patches"][PURL]["uuid"], UUID,
        "manifest must record the critical patch; got {manifest}"
    );
}

/// Same package, but the user has no paid access. Scan never prompts:
/// `selection_args` forces `--yes`, so `select_patches` auto-selects the
/// top-ranked accessible patch, and the ranking alone decides.
#[tokio::test]
#[serial]
async fn scan_apply_picks_critical_for_free_user_via_ranked_prompt_order() {
    let server = MockServer::start().await;
    mock_two_patches(&server, false).await;
    mock_view_with_blob(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Agent);

    run_scrubbed(args).await;

    let reqs = recorded(&server).await;
    assert_eq!(
        view_gets(&reqs, UUID),
        1,
        "non-TTY auto-select takes option 0, which must be the critical patch"
    );
    assert_eq!(view_gets(&reqs, UUID_LOW), 0);
}

/// Mock `view/<uuid>` for an explicit uuid, echoing back its own
/// `publishedAt`. Both patches in the date-tiebreak fixture get one, so a
/// wrong selection produces a *wrong* answer rather than a 404 — the test
/// then discriminates on selection alone, not on which mock happens to
/// exist.
async fn mock_view_for(server: &MockServer, uuid: &str, published_at: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "uuid": uuid,
            "purl": PURL,
            "publishedAt": published_at,
            "files": {
                "package/index.js": {
                    "beforeHash": "0000000000000000000000000000000000000000000000000000000000000000",
                    "afterHash":  "d2802877eb1c2f442d30d18abcb281cb2830875571624544f2f1acb36480997e",
                    "blobContent": "cGF0Y2hlZAo=",
                }
            },
            "vulnerabilities": {},
            "description": "x", "license": "MIT", "tier": "free",
        })))
        .mount(server)
        .await;
}

/// Severity ties, so the PATCH PUBLISH DATE is the only thing left to
/// decide — and it must decide correctly.
///
/// This is the end-to-end guard for "recency means the date the patch was
/// published, not the date the package was released". Both patches are for
/// the same `PURL` (one package version, one upstream release date) and both
/// are `HIGH`; they differ only in `publishedAt`. The fixture uses the real
/// production values from `pkg:npm/axios@1.6.0`.
///
/// Non-vacuity, two ways: the older patch is listed FIRST in the response
/// (so a positional `.first()` picks it) and its UUID sorts first (so the
/// UUID tiebreak — which is exactly where a package-level date would land
/// us, both keys being equal — also picks it). Only a genuine per-patch date
/// yields `UUID_NEWER`.
#[tokio::test]
#[serial]
async fn scan_apply_picks_the_more_recently_published_patch_when_severity_ties() {
    const UUID_OLDER: &str = "0bc312a6-1b43-46bb-ba83-95b53867deb3";
    const UUID_NEWER: &str = "83f5a654-db80-4086-aa3d-593036fe7c7d";
    const PUBLISHED_OLDER: &str = "Fri, 27 Mar 2026 19:12:42 GMT";
    const PUBLISHED_NEWER: &str = "Mon, 03 Aug 2026 20:23:06 GMT";
    assert!(
        UUID_OLDER < UUID_NEWER,
        "uuid tiebreak favors the older patch"
    );

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{ "purl": PURL, "patches": [
                { "uuid": UUID_OLDER, "purl": PURL, "tier": "free", "cveIds": [], "ghsaIds": [],
                  "severity": "HIGH", "title": "older", "publishedAt": PUBLISHED_OLDER },
                { "uuid": UUID_NEWER, "purl": PURL, "tier": "free", "cveIds": [], "ghsaIds": [],
                  "severity": "HIGH", "title": "newer", "publishedAt": PUBLISHED_NEWER },
            ]}],
            "canAccessPaidPatches": true,
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": [
                { "uuid": UUID_OLDER, "purl": PURL, "publishedAt": PUBLISHED_OLDER,
                  "description": "older", "license": "MIT", "tier": "free",
                  "vulnerabilities": { "GHSA-4hjh-wcwx-xvwj": {
                      "cves": ["CVE-2025-58754"], "summary": "s",
                      "severity": "HIGH", "description": "d" }}},
                { "uuid": UUID_NEWER, "purl": PURL, "publishedAt": PUBLISHED_NEWER,
                  "description": "newer", "license": "MIT", "tier": "free",
                  "vulnerabilities": { "GHSA-jr5f-v2jv-69x6": {
                      "cves": ["CVE-2025-27152"], "summary": "s",
                      "severity": "HIGH", "description": "d" }}},
            ],
            "canAccessPaidPatches": true,
        })))
        .mount(&server)
        .await;
    mock_view_for(&server, UUID_OLDER, PUBLISHED_OLDER).await;
    mock_view_for(&server, UUID_NEWER, PUBLISHED_NEWER).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Agent);

    run_scrubbed(args).await;

    let reqs = recorded(&server).await;
    assert_eq!(
        view_gets(&reqs, UUID_NEWER),
        1,
        "the more recently published patch must be the one fetched"
    );
    assert_eq!(
        view_gets(&reqs, UUID_OLDER),
        0,
        "the older patch must not be fetched"
    );

    // Provenance: the manifest's `exportedAt` must be the SELECTED patch's
    // own publish date. A wrong value here would mean the record and the
    // blob came from different patches.
    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(tmp.path().join(".socket/manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["patches"][PURL]["uuid"], UUID_NEWER);
    assert_eq!(
        manifest["patches"][PURL]["exportedAt"], PUBLISHED_NEWER,
        "exportedAt must carry the selected patch's own publishedAt; got {manifest}"
    );
}

// The JSON `updates[]` counterpart to these two — that the candidate UUID
// scan *reports* is the one apply *installs* — needs stdout, so it lives in
// the subprocess suite as
// `scan_invariants::scan_update_candidate_is_the_highest_ranked_patch`.

// ---------------------------------------------------------------------------
// --prune (without --mode agent)
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_prune_only_dry_run_reports_orphans() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "still-installed", "1.0.0");
    // Manifest has a stale entry for a package that's not installed.
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        r#"{ "patches": {
            "pkg:npm/stale@1.0.0": {
                "uuid": "22222222-2222-4222-8222-222222222222",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {}, "vulnerabilities": {},
                "description": "stale", "license": "MIT", "tier": "free"
            }
        }}"#,
    )
    .unwrap();

    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.prune = true;
    args.common.dry_run = true;

    assert_eq!(run_scrubbed(args).await, 0);
    // Dry-run preserves the manifest *entirely* unchanged — the stale entry
    // must survive and remain the sole entry (a buggy preview that actually
    // pruned, or that added/dropped entries, must fail here).
    let body = std::fs::read_to_string(tmp.path().join(".socket/manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&body).unwrap();
    let patches = manifest["patches"].as_object().unwrap();
    assert_eq!(
        patches.len(),
        1,
        "dry-run prune must not mutate the manifest"
    );
    assert!(
        patches.contains_key("pkg:npm/stale@1.0.0"),
        "stale entry must be preserved by a dry-run prune; got {manifest}"
    );
}

#[tokio::test]
#[serial]
async fn scan_prune_only_wet_removes_orphans() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "still-installed", "1.0.0");
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    // Two manifest entries: one orphan (not installed) and one for the
    // package that IS installed. Prune must remove ONLY the orphan and leave
    // the live entry untouched. With a single orphan-only manifest, a buggy
    // prune that wipes EVERYTHING would also pass `len == 0`; the live entry
    // is what makes this test discriminate orphan-prune from manifest-wipe.
    std::fs::write(
        socket.join("manifest.json"),
        r#"{ "patches": {
            "pkg:npm/orphan@1.0.0": {
                "uuid": "33333333-3333-4333-8333-333333333333",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {}, "vulnerabilities": {},
                "description": "orphan", "license": "MIT", "tier": "free"
            },
            "pkg:npm/still-installed@1.0.0": {
                "uuid": "44444444-4444-4444-8444-444444444444",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {}, "vulnerabilities": {},
                "description": "live", "license": "MIT", "tier": "free"
            }
        }}"#,
    )
    .unwrap();

    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.prune = true;

    assert_eq!(run_scrubbed(args).await, 0);
    let body = std::fs::read_to_string(tmp.path().join(".socket/manifest.json")).unwrap();
    let m: serde_json::Value = serde_json::from_str(&body).unwrap();
    let patches = m["patches"].as_object().unwrap();
    assert_eq!(
        patches.len(),
        1,
        "prune must remove exactly the orphan and keep the live entry; got {m}"
    );
    assert!(
        !patches.contains_key("pkg:npm/orphan@1.0.0"),
        "orphan (not installed) must be pruned; got {m}"
    );
    assert!(
        patches.contains_key("pkg:npm/still-installed@1.0.0"),
        "live entry (installed) must NOT be pruned; got {m}"
    );
}

/// A manifest record with one patched file, and its two blobs on disk.
fn write_record_with_blobs(root: &Path, purls: &[&str]) {
    let socket = root.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let mut patches = serde_json::Map::new();
    for (i, purl) in purls.iter().enumerate() {
        let (before, after) = (format!("{:064x}", 0xb0 + i), format!("{:064x}", 0xa0 + i));
        for blob in [&before, &after] {
            std::fs::write(socket.join("blobs").join(blob), "blob").unwrap();
        }
        patches.insert(
            purl.to_string(),
            serde_json::json!({
                "uuid": format!("5555555{i}-5555-4555-8555-555555555555"),
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": { "index.js": { "beforeHash": before, "afterHash": after } },
                "vulnerabilities": {},
                "description": "record", "license": "MIT", "tier": "free"
            }),
        );
    }
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::json!({ "patches": patches }).to_string(),
    )
    .unwrap();
}

fn manifest_purls(root: &Path) -> Vec<String> {
    let body = std::fs::read_to_string(root.join(".socket/manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mut purls: Vec<String> = manifest["patches"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    purls.sort();
    purls
}

fn blob_count(root: &Path) -> usize {
    std::fs::read_dir(root.join(".socket/blobs")).map_or(0, |dir| dir.count())
}

/// Both scopes share `<cwd>/.socket/manifest.json`, and a global run crawls
/// only the global installs. Its prune must not read the project's records
/// as uninstalled: dropping them deletes the blobs the project's `apply`
/// and `rollback` need. Only the entry neither scope accounts for goes.
#[tokio::test]
#[serial]
async fn scan_global_prune_keeps_the_projects_entries() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    write_root_package_json(&project);
    write_npm_package(&project, "project-only", "1.0.0");
    // Lockfile-listed, not installed: the project's own prune keeps it.
    std::fs::write(
        project.join("package-lock.json"),
        r#"{ "name": "in-proc-scan-test", "version": "0.0.0", "lockfileVersion": 3,
            "packages": {
              "": { "name": "in-proc-scan-test", "version": "0.0.0" },
              "node_modules/project-only": { "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/project-only/-/project-only-1.0.0.tgz" },
              "node_modules/locked-only": { "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/locked-only/-/locked-only-1.0.0.tgz" }
            } }"#,
    )
    .unwrap();
    write_record_with_blobs(
        &project,
        &[
            "pkg:npm/project-only@1.0.0",
            "pkg:npm/locked-only@1.0.0",
            "pkg:npm/installed-nowhere@1.0.0",
        ],
    );
    let global_root = tmp.path().join("global/lib");
    write_npm_package(&global_root, "global-pkg", "2.0.0");
    let global = global_root.join("node_modules");

    for dry_run in [true, false] {
        let mut args = default_args(&project);
        args.common.api_url = Some(server.uri());
        args.common.global_prefix = Some(global.clone());
        args.common.dry_run = dry_run;
        args.prune = true;
        assert_eq!(run_scrubbed(args).await, 0);
    }

    assert_eq!(
        manifest_purls(&project),
        ["pkg:npm/locked-only@1.0.0", "pkg:npm/project-only@1.0.0"],
        "a global prune drops only what neither scope accounts for"
    );
    assert_eq!(blob_count(&project), 4, "the kept records keep their blobs");
}

/// The project's Bundler lock names a gem only by its precompiled
/// platform builds (no `ruby` entry). The lock still resolves that gem, so
/// a global prune keeps its records like any other lockfile-listed entry
/// of the project (#2452).
#[tokio::test]
#[serial]
async fn scan_global_prune_keeps_a_gem_the_project_locks_only_as_platform_builds() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("Gemfile"),
        "source 'https://rubygems.org'\ngem 'socket-fixture-gem', '1.19.7'\n",
    )
    .unwrap();
    std::fs::write(
        project.join("Gemfile.lock"),
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    \
         socket-fixture-gem (1.19.7-arm64-darwin)\n    socket-fixture-gem (1.19.7-x86_64-linux-gnu)\n\n\
         PLATFORMS\n  arm64-darwin\n  x86_64-linux\n\nDEPENDENCIES\n  socket-fixture-gem (= 1.19.7)\n\n\
         BUNDLED WITH\n   2.6.9\n",
    )
    .unwrap();
    write_record_with_blobs(
        &project,
        &[
            "pkg:gem/socket-fixture-gem@1.19.7?platform=arm64-darwin",
            "pkg:gem/socket-fixture-gem@1.19.7?platform=x86_64-linux-gnu",
            "pkg:gem/socket-fixture-gone@1.0.0",
        ],
    );
    let global_root = tmp.path().join("global/lib");
    write_npm_package(&global_root, "global-pkg", "2.0.0");
    let global = global_root.join("node_modules");

    for dry_run in [true, false] {
        let mut args = default_args(&project);
        args.common.api_url = Some(server.uri());
        args.common.global_prefix = Some(global.clone());
        args.common.dry_run = dry_run;
        args.prune = true;
        assert_eq!(run_scrubbed(args).await, 0);
    }

    assert_eq!(
        manifest_purls(&project),
        [
            "pkg:gem/socket-fixture-gem@1.19.7?platform=arm64-darwin",
            "pkg:gem/socket-fixture-gem@1.19.7?platform=x86_64-linux-gnu",
        ],
        "a global prune keeps the builds the project's lock names"
    );
    assert_eq!(blob_count(&project), 4, "the kept records keep their blobs");
}

/// The project's npm lock names a package only as the copy a dependency
/// ships in its own tarball (`inBundle: true`). The lock still resolves
/// that copy, so a global prune keeps its record like any other
/// lockfile-listed entry of the project (#2610).
#[tokio::test]
#[serial]
async fn scan_global_prune_keeps_a_copy_a_dependency_of_the_project_bundles() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    write_root_package_json(&project);
    std::fs::write(
        project.join("package-lock.json"),
        r#"{ "name": "in-proc-scan-test", "version": "0.0.0", "lockfileVersion": 3,
            "packages": {
              "": { "name": "in-proc-scan-test", "version": "0.0.0",
                "devDependencies": { "host": "file:host-1.0.0.tgz" } },
              "node_modules/host": { "version": "1.0.0", "resolved": "file:host-1.0.0.tgz",
                "bundleDependencies": ["bundled-only"], "dev": true,
                "dependencies": { "bundled-only": "1.3.0" } },
              "node_modules/host/node_modules/bundled-only": { "version": "1.3.0",
                "dev": true, "inBundle": true }
            } }"#,
    )
    .unwrap();
    write_record_with_blobs(
        &project,
        &[
            "pkg:npm/bundled-only@1.3.0",
            "pkg:npm/bundled-only@1.2.0",
            "pkg:npm/installed-nowhere@1.0.0",
        ],
    );
    let global_root = tmp.path().join("global/lib");
    write_npm_package(&global_root, "global-pkg", "2.0.0");
    let global = global_root.join("node_modules");

    for dry_run in [true, false] {
        let mut args = default_args(&project);
        args.common.api_url = Some(server.uri());
        args.common.global_prefix = Some(global.clone());
        args.common.dry_run = dry_run;
        args.prune = true;
        assert_eq!(run_scrubbed(args).await, 0);
    }

    assert_eq!(
        manifest_purls(&project),
        ["pkg:npm/bundled-only@1.3.0"],
        "a global prune keeps the copy the project's lock names, at its version"
    );
    assert_eq!(blob_count(&project), 2, "the kept record keeps its blobs");
}

/// The project's `requirements.txt` pins a release under another PEP 440
/// spelling than its record (`==1.16` for the registry's `1.16.0`). pip
/// installs the record's release for that pin, so a global prune keeps
/// the record like any other lockfile-listed entry of the project; the
/// record of a release the project moved off still goes (#2866).
#[tokio::test]
#[serial]
async fn scan_global_prune_keeps_a_pypi_release_the_project_pins_under_another_spelling() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    // An empty environment of the project's own: nothing is installed,
    // and no interpreter of the machine stands in for it.
    std::fs::create_dir_all(project.join(".venv").join(if cfg!(windows) {
        "Lib/site-packages"
    } else {
        "lib/python3.11/site-packages"
    }))
    .unwrap();
    std::fs::write(
        project.join("requirements.txt"),
        "socket-fixture-pin==1.16\nsocket-fixture-moved==2.0\n",
    )
    .unwrap();
    write_record_with_blobs(
        &project,
        &[
            "pkg:pypi/socket-fixture-pin@1.16.0",
            "pkg:pypi/socket-fixture-moved@1.0.0",
        ],
    );
    let global_root = tmp.path().join("global/lib");
    write_npm_package(&global_root, "global-pkg", "2.0.0");
    let global = global_root.join("node_modules");

    for dry_run in [true, false] {
        let mut args = default_args(&project);
        args.common.api_url = Some(server.uri());
        args.common.global_prefix = Some(global.clone());
        args.common.dry_run = dry_run;
        args.prune = true;
        assert_eq!(run_scrubbed(args).await, 0);
    }

    assert_eq!(
        manifest_purls(&project),
        ["pkg:pypi/socket-fixture-pin@1.16.0"],
        "a global prune keeps the release the project's requirements pin"
    );
    assert_eq!(blob_count(&project), 2, "the kept record keeps its blobs");
}

/// A prune whose manifest rewrite fails has pruned nothing: the manifest on
/// disk still names every entry, so their blobs must survive the sweep.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn scan_prune_keeps_blobs_when_the_manifest_cannot_be_rewritten() {
    use std::os::unix::fs::PermissionsExt;
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "still-installed", "1.0.0");
    write_record_with_blobs(tmp.path(), &["pkg:npm/orphan@1.0.0"]);
    let socket = tmp.path().join(".socket");
    // The lock file exists already, so the read-only directory refuses only
    // the manifest's staged rewrite. `blobs/` stays writable.
    std::fs::write(socket.join("apply.lock"), "").unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o555)).unwrap();
    let read_only = std::fs::write(socket.join("probe"), "").is_err();

    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.prune = true;
    let code = run_scrubbed(args).await;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !read_only {
        return; // root ignores the mode bits; nothing to observe
    }

    assert_eq!(code, 0, "a GC that could not run does not fail the scan");
    assert_eq!(manifest_purls(tmp.path()), ["pkg:npm/orphan@1.0.0"]);
    assert_eq!(
        blob_count(tmp.path()),
        2,
        "the entry is still in the manifest, so its blobs are still referenced"
    );
}

// ---------------------------------------------------------------------------
// --sync (== --mode agent --prune)
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_sync_full_cycle_against_clean_project() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    mock_by_package(&server).await;
    mock_view_with_blob(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.sync = true;

    let code = run_scrubbed(args).await;
    // --sync == --mode agent --prune; apply over the hash-mismatched fixture file
    // deterministically partial-fails (exit 1) just like the apply-wet case.
    assert_eq!(
        code, 1,
        "sync over a hash-mismatched file must partial-fail"
    );

    // The full apply pipeline ran: view fetched, manifest written with the
    // package, and the after-blob persisted with the exact decoded bytes.
    let reqs = recorded(&server).await;
    assert_eq!(view_gets(&reqs, UUID), 1, "sync must fetch the patch view");

    let manifest_path = tmp.path().join(".socket/manifest.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert!(
        manifest["patches"].get(PURL).is_some(),
        "sync manifest must record {PURL}; got {manifest}"
    );

    let after_hash = "d2802877eb1c2f442d30d18abcb281cb2830875571624544f2f1acb36480997e";
    let blob = tmp.path().join(".socket/blobs").join(after_hash);
    assert!(blob.exists(), "sync must write the after-blob");
    assert_eq!(std::fs::read(&blob).unwrap(), b"patched\n");
}

// ---------------------------------------------------------------------------
// --batch-size affects chunking
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_small_batch_size_chunks_requests() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "pkg-a", "1.0.0");
    write_npm_package(tmp.path(), "pkg-b", "2.0.0");
    write_npm_package(tmp.path(), "pkg-c", "3.0.0");

    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.batch_size = Some(1); // force 3 separate API calls
    assert_eq!(run_scrubbed(args).await, 0);
    // The whole point of this test: batch_size=1 over 3 discovered packages
    // must produce exactly 3 separate batch requests, each carrying one
    // package. The original test asserted *nothing* about chunking.
    let reqs = recorded(&server).await;
    let posts = batch_posts(&reqs);
    assert_eq!(
        posts.len(),
        3,
        "batch_size=1 over 3 packages must chunk into 3 requests; got {}",
        posts.len()
    );
    // Each chunk carries exactly one of the three packages, and together
    // they cover all three.
    let mut covered: Vec<bool> = vec![false, false, false];
    for p in &posts {
        let body = req_body(p);
        let hits = ["pkg-a", "pkg-b", "pkg-c"]
            .iter()
            .filter(|n| body.contains(*n))
            .count();
        assert_eq!(
            hits, 1,
            "each chunk must carry exactly one package; body={body}"
        );
        for (i, n) in ["pkg-a", "pkg-b", "pkg-c"].iter().enumerate() {
            if body.contains(n) {
                covered[i] = true;
            }
        }
    }
    assert!(
        covered.iter().all(|c| *c),
        "all three packages must be queried"
    );
}

// ---------------------------------------------------------------------------
// --ecosystems filter
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_ecosystems_filter_excludes_others() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "npm-pkg", "1.0.0");

    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.common.ecosystems = Some(vec!["pypi".to_string()]);
    assert_eq!(run_scrubbed(args).await, 0);
    // The npm package must be filtered out by `--ecosystems pypi`. With no
    // surviving packages the batch API is never queried — proving the
    // filter actually excluded the npm package rather than the scan just
    // happening to exit 0. A regression that ignored the filter would send
    // the npm purl and fail this assertion.
    let reqs = recorded(&server).await;
    let posts = batch_posts(&reqs);
    assert!(
        posts.is_empty(),
        "ecosystem filter must exclude the npm package; saw {} batch POST(s): {:?}",
        posts.len(),
        posts.iter().map(|p| req_body(p)).collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------
// Non-JSON output (table-printing path)
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_non_json_with_patches_prints_table() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.common.json = false;
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Agent);

    let code = run_scrubbed(args).await;
    // Non-JSON path: discovery → batch query → render table → fetch
    // per-package details. We only mount the batch mock, so the detail
    // query 404s, which the client reads as "no records": nothing to
    // select, a clean exit 0, exactly like the `--json` arm (#1062).
    assert_eq!(
        code, 0,
        "an empty detail result is no patch to apply, not a failure"
    );
    // Prove the table-rendering path actually ran against real discovered
    // data: the batch endpoint was queried with the package, and the path
    // proceeded to the per-package detail fetch (i.e. it had a row to print).
    let reqs = recorded(&server).await;
    let posts = batch_posts(&reqs);
    assert_eq!(posts.len(), 1, "table path must query the batch endpoint");
    assert!(
        req_body(posts[0]).contains(PURL),
        "batch query must carry the discovered purl"
    );
    assert!(
        by_package_gets(&reqs) >= 1,
        "table path must proceed to fetch per-package patch details"
    );
}

#[tokio::test]
#[serial]
async fn scan_non_json_empty_project_friendly_message() {
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.common.json = false;

    assert_eq!(run_scrubbed(args).await, 0);
    // No packages crawled → the friendly "No packages found" path → no API
    // call at all.
    let reqs = recorded(&server).await;
    assert!(
        batch_posts(&reqs).is_empty(),
        "empty project must not query the batch API"
    );
}

// ---------------------------------------------------------------------------
// API error handling
//
// Documented intent: "surface this as a full scan failure rather than
// silently reporting zero patches" — scan/mod.rs bails with exit 1 when
// batch_error_count == total_batches, and discover_selected likewise errors
// when every detail query fails. These pin both levels.
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_api_500_does_not_panic() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(500).set_body_string("oh no"))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());

    let code = run_scrubbed(args).await;

    // Real path actually executed: the batch endpoint was queried (and 500'd)
    // and no spurious manifest was written.
    let reqs = recorded(&server).await;
    assert_eq!(
        batch_posts(&reqs).len(),
        1,
        "the batch endpoint must be queried"
    );
    assert!(
        !tmp.path().join(".socket/manifest.json").exists(),
        "a fully-failed scan must not write a manifest"
    );

    // Regression guard (bug fixed — see section comment above): when every
    // batch errors, the scan must NOT report plain success.
    assert_ne!(
        code, 0,
        "scan must report failure (non-zero exit) when ALL API batches fail; \
         a 0 here is the documented 'reports success on total failure' bug"
    );
}

#[tokio::test]
#[serial]
async fn scan_unreachable_api_does_not_panic() {
    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some("http://127.0.0.1:1".to_string());

    let code = run_scrubbed(args).await;

    assert!(
        !tmp.path().join(".socket/manifest.json").exists(),
        "an unreachable-API scan must not write a manifest"
    );

    // Same regression guard as above: a connection failure on every batch
    // must surface as a non-zero exit, not a silent success.
    assert_ne!(
        code, 0,
        "scan must report failure when the API is unreachable for every batch"
    );
}

#[tokio::test]
#[serial]
async fn scan_apply_all_detail_queries_failed_is_an_error() {
    // The batch phase succeeds (one package with a patch), but EVERY
    // per-package detail query 500s. Discovery then has no trustworthy
    // patch data to select from — the same "total failure must not look
    // like 'no patches'" rule the batch loop enforces one level up. A 404
    // is different (the client maps it to an empty result = genuinely no
    // patches); this guards genuine errors only.
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Agent);

    let code = run_scrubbed(args).await;

    assert!(
        !tmp.path().join(".socket/manifest.json").exists(),
        "a fully-failed detail phase must not write a manifest"
    );
    assert_ne!(
        code, 0,
        "scan --json --mode agent must report failure when EVERY patch-detail \
         query errors; exit 0 masks a total API outage as 'no patches'"
    );
}

// ---------------------------------------------------------------------------
// Regression: --batch-size 0 must not panic
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_batch_size_zero_does_not_panic() {
    // `--batch-size 0` (or `SOCKET_BATCH_SIZE=0`) is unvalidated at the
    // parser. A zero divisor/chunk-size would panic the API-query loop
    // (`len.div_ceil(0)` / `all_purls.chunks(0)`), aborting the process on
    // any non-empty project. It must instead clamp to a one-package batch
    // and complete normally.
    let server = MockServer::start().await;
    mock_batch_one(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.batch_size = Some(0);

    // No panic, and the discovered package still reaches the batch endpoint
    // (proving the loop ran rather than being skipped).
    assert_eq!(run_scrubbed(args).await, 0);
    let reqs = recorded(&server).await;
    let posts = batch_posts(&reqs);
    assert_eq!(
        posts.len(),
        1,
        "batch must still be queried with a clamped size"
    );
    assert!(
        req_body(posts[0]).contains(PURL),
        "the discovered purl must be sent even with --batch-size 0"
    );
}

// ---------------------------------------------------------------------------
// Regression: --ecosystems filtering must not let --prune delete installed
// packages of the filtered-out ecosystems.
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_prune_with_ecosystem_filter_keeps_other_ecosystem() {
    // Two ecosystems are installed: an npm package and a RubyGem. The
    // manifest holds three entries: the installed npm pkg, an *uninstalled*
    // npm orphan, and the installed gem. We scan with `--ecosystems npm
    // --prune`.
    //
    // Prune must reference what is actually INSTALLED, not what this scan
    // chose to query. So: the npm orphan is pruned (genuinely gone), the
    // installed npm entry is kept, and the installed gem entry is kept —
    // even though `--ecosystems npm` excluded it from the query/display.
    //
    // The bug this guards: prune keyed off the `--ecosystems`-filtered crawl
    // set, so the gem (filtered out, but installed) looked "uninstalled" and
    // was silently pruned along with its blobs — cross-ecosystem data loss.
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "live-npm", "1.0.0");
    write_gem_package(tmp.path(), "live-gem", "2.0.0");

    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        r#"{ "patches": {
            "pkg:npm/live-npm@1.0.0": {
                "uuid": "11111111-1111-4111-8111-111111111111",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {}, "vulnerabilities": {},
                "description": "live npm", "license": "MIT", "tier": "free"
            },
            "pkg:npm/orphan-npm@9.9.9": {
                "uuid": "22222222-2222-4222-8222-222222222222",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {}, "vulnerabilities": {},
                "description": "orphan npm", "license": "MIT", "tier": "free"
            },
            "pkg:gem/live-gem@2.0.0": {
                "uuid": "33333333-3333-4333-8333-333333333333",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {}, "vulnerabilities": {},
                "description": "live gem", "license": "MIT", "tier": "free"
            }
        }}"#,
    )
    .unwrap();

    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.common.ecosystems = Some(vec!["npm".to_string()]);
    args.prune = true;

    assert_eq!(run_scrubbed(args).await, 0);

    let body = std::fs::read_to_string(socket.join("manifest.json")).unwrap();
    let m: serde_json::Value = serde_json::from_str(&body).unwrap();
    let patches = m["patches"].as_object().unwrap();

    assert!(
        !patches.contains_key("pkg:npm/orphan-npm@9.9.9"),
        "the genuinely-uninstalled npm orphan must be pruned; got {m}"
    );
    assert!(
        patches.contains_key("pkg:npm/live-npm@1.0.0"),
        "the installed npm entry must be kept; got {m}"
    );
    assert!(
        patches.contains_key("pkg:gem/live-gem@2.0.0"),
        "an installed package of a filtered-OUT ecosystem must NOT be pruned; got {m}"
    );
    assert_eq!(
        patches.len(),
        2,
        "exactly the orphan should be removed; got {m}"
    );
}

// ---------------------------------------------------------------------------
// Regression: --prune must not delete manifest entries of ecosystems this
// build never crawled.
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_prune_keeps_entry_of_uncrawled_ecosystem() {
    // `.socket/manifest.json` is a COMMITTED, shared file. A teammate on a
    // newer CLI can add a patch for an ecosystem this binary has no crawler
    // for (here `pkg:hex/…`). That purl is never looked for, so
    // its absence from the crawl says nothing about whether it is installed
    // — yet prune treated "not in scanned_purls" as "uninstalled" and
    // deleted both the entry and its blob: silent, cross-machine patch loss.
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "live-npm", "1.0.0");

    let socket = tmp.path().join(".socket");
    let blobs = socket.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    let after_hash = "a".repeat(64);
    let blob = blobs.join(&after_hash);
    std::fs::write(&blob, vec![0u8; 64]).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        format!(
            r#"{{ "patches": {{
            "pkg:npm/live-npm@1.0.0": {{
                "uuid": "11111111-1111-4111-8111-111111111111",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {{}}, "vulnerabilities": {{}},
                "description": "live npm", "license": "MIT", "tier": "free"
            }},
            "pkg:npm/orphan-npm@9.9.9": {{
                "uuid": "22222222-2222-4222-8222-222222222222",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {{}}, "vulnerabilities": {{}},
                "description": "orphan npm", "license": "MIT", "tier": "free"
            }},
            "pkg:hex/plug@1.14.0": {{
                "uuid": "33333333-3333-4333-8333-333333333333",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {{
                    "lib/plug.ex": {{
                        "beforeHash": "{zeros}",
                        "afterHash": "{after_hash}"
                    }}
                }},
                "vulnerabilities": {{}},
                "description": "unsupported ecosystem", "license": "MIT", "tier": "free"
            }}
        }}}}"#,
            zeros = "0".repeat(64),
        ),
    )
    .unwrap();

    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.prune = true;

    assert_eq!(run_scrubbed(args).await, 0);

    let body = std::fs::read_to_string(socket.join("manifest.json")).unwrap();
    let m: serde_json::Value = serde_json::from_str(&body).unwrap();
    let patches = m["patches"].as_object().unwrap();

    assert!(
        !patches.contains_key("pkg:npm/orphan-npm@9.9.9"),
        "the genuinely-uninstalled npm orphan must still be pruned; got {m}"
    );
    assert!(
        patches.contains_key("pkg:npm/live-npm@1.0.0"),
        "the installed npm entry must be kept; got {m}"
    );
    assert!(
        patches.contains_key("pkg:hex/plug@1.14.0"),
        "an entry of an ecosystem this build never crawled must NOT be pruned; got {m}"
    );
    assert!(
        blob.exists(),
        "the uncrawled entry's blob must survive the orphan sweep"
    );
}

// ---------------------------------------------------------------------------
// Regression: ambient VIRTUAL_ENV must not leak into the scan.
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_ignores_ambient_virtual_env() {
    // Mutation guard for `run_scrubbed`: plants a populated decoy venv in
    // VIRTUAL_ENV and scans an empty project — no purl may reach the API.
    // Without the scrub the python crawler honors VIRTUAL_ENV first and
    // "discovers" the decoy package (proven RED: the batch POST carried
    // pkg:pypi/decoy-pkg@9.9.9). Tests are #[serial], so the env mutation
    // cannot race another test.
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;

    let decoy = tempfile::tempdir().unwrap();
    // The venv layout the Python crawler reads on this platform (Windows
    // has no per-version directory), so the decoy is one it would find.
    let site_packages = if cfg!(windows) {
        decoy.path().join("Lib").join("site-packages")
    } else {
        decoy.path().join("lib/python3.11/site-packages")
    };
    let dist_info = site_packages.join("decoy_pkg-9.9.9.dist-info");
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.1\nName: decoy-pkg\nVersion: 9.9.9\n",
    )
    .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());

    std::env::set_var("VIRTUAL_ENV", decoy.path());
    let code = run_scrubbed(args).await;
    std::env::remove_var("VIRTUAL_ENV");

    assert_eq!(code, 0);
    let reqs = recorded(&server).await;
    assert!(
        batch_posts(&reqs).is_empty(),
        "ambient VIRTUAL_ENV must not inject its packages into a scan of an \
         unrelated project; saw {} batch POST(s): {:?}",
        batch_posts(&reqs).len(),
        batch_posts(&reqs)
            .iter()
            .map(|p| req_body(p))
            .collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------
// Regression: non-JSON --dry-run must not mutate (apply or prune).
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_non_json_dry_run_does_not_mutate() {
    // `--dry-run` is documented as a non-mutating preview. The JSON path
    // honored it; the interactive (non-JSON) path ignored it and ran the
    // real download/apply + a mutating prune GC. With a stale manifest entry
    // present and `--prune` set, an un-honored dry-run would prune it (and
    // download/write blobs). It must instead preview and leave disk intact.
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    mock_by_package(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");

    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = r#"{ "patches": {
        "pkg:npm/stale@1.0.0": {
            "uuid": "22222222-2222-4222-8222-222222222222",
            "exportedAt": "2024-01-01T00:00:00Z",
            "files": {}, "vulnerabilities": {},
            "description": "stale", "license": "MIT", "tier": "free"
        }
    }}"#;
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();
    let before = std::fs::read_to_string(socket.join("manifest.json")).unwrap();

    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.common.json = false; // interactive path
    args.prune = true;
    args.common.dry_run = true;

    assert_eq!(run_scrubbed(args).await, 0);

    // Manifest is byte-for-byte unchanged: neither the apply nor the prune
    // GC touched it.
    let after = std::fs::read_to_string(socket.join("manifest.json")).unwrap();
    assert_eq!(
        after, before,
        "non-JSON dry-run must not mutate the manifest"
    );
    assert!(
        !socket.join("blobs").exists(),
        "non-JSON dry-run must not download/write blobs"
    );
    // Prove the path actually reached the patch-selection stage (and thus
    // the dry-run short-circuit), rather than bailing earlier: details for
    // the discovered package were fetched via the by-package endpoint.
    let reqs = recorded(&server).await;
    assert!(
        by_package_gets(&reqs) >= 1,
        "non-JSON scan must fetch patch details before the dry-run stop"
    );
}

// ---------------------------------------------------------------------------
// Maven/NuGet are first-class: every scan mode discovers them.
// ---------------------------------------------------------------------------

/// Maven and NuGet have no runtime gate: every scan mode (default,
/// `--mode hosted`, `--mode vendored`) must crawl both with no opt-in of
/// any kind. The oracle is the batch POST body — it carries exactly the
/// purls the crawl discovered, so a resurrected gate shows up as the
/// purls (the only installed packages) going missing.
#[tokio::test]
#[serial]
async fn scan_discovers_maven_and_nuget_in_every_mode() {
    let _no_jvm_caches = NoJvmCaches::new();
    use socket_patch_cli::commands::scan::ScanMode;

    const MAVEN_PURL: &str = "pkg:maven/org.example/foo@1.0.0";
    const NUGET_PURL: &str = "pkg:nuget/Foo@1.0.0";

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    // Maven: a pom declaring the artifact (a project-mode crawl keeps only
    // what the project's poms reach, #265) + a local repository the crawler
    // reaches via MAVEN_REPO_LOCAL (verified by the version dir's `.pom`).
    std::fs::write(
        tmp.path().join("pom.xml"),
        "<project><dependencies><dependency><groupId>org.example</groupId>\
         <artifactId>foo</artifactId><version>1.0.0</version></dependency>\
         </dependencies></project>\n",
    )
    .unwrap();
    let artifact_dir = tmp.path().join("m2repo/org/example/foo/1.0.0");
    std::fs::create_dir_all(&artifact_dir).unwrap();
    std::fs::write(artifact_dir.join("foo-1.0.0.pom"), "<project/>").unwrap();
    // NuGet: project marker + legacy `packages/<Name>.<Version>/` layout
    // (verified by the `.nuspec`) — reachable without any env override.
    std::fs::write(tmp.path().join("app.csproj"), "<Project></Project>\n").unwrap();
    let nupkg_dir = tmp.path().join("packages/Foo.1.0.0");
    std::fs::create_dir_all(&nupkg_dir).unwrap();
    std::fs::write(nupkg_dir.join("Foo.nuspec"), "<package/>").unwrap();

    std::env::set_var("MAVEN_REPO_LOCAL", tmp.path().join("m2repo"));

    for mode in [None, Some(ScanMode::Hosted), Some(ScanMode::Vendored)] {
        let server = MockServer::start().await;
        mock_batch_empty(&server).await;

        let mut args = default_args(tmp.path());
        args.common.api_url = Some(server.uri());
        args.mode = mode;

        assert_eq!(run_scrubbed(args).await, 0, "mode {mode:?} must exit 0");

        let reqs = recorded(&server).await;
        let posts = batch_posts(&reqs);
        assert_eq!(
            posts.len(),
            1,
            "mode {mode:?} must query the batch API once for the crawled packages"
        );
        let body = req_body(posts[0]);
        assert!(
            body.contains(MAVEN_PURL),
            "mode {mode:?} must discover maven with no opt-in; body: {body}"
        );
        assert!(
            body.contains(NUGET_PURL),
            "mode {mode:?} must discover nuget with no opt-in; body: {body}"
        );
    }
    std::env::remove_var("MAVEN_REPO_LOCAL");
}

// ---------------------------------------------------------------------------
// Regression: `scan --mode vendored --dry-run --vex` must skip the embedded VEX.
//
// The vendor JSON dry-run arm handed base_code 0 straight to
// `embed_vex_into_json`, which generated the document for real: on a
// not-yet-vendored project (no manifest) generation failed and flipped the
// whole dry run to exit 1; with attestable state it wrote the VEX file to
// disk — a mutation during --dry-run. Both must be skipped instead
// (apply.rs's precedent: a dry run has no just-vendored state to attest).
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn scan_vendor_dry_run_with_vex_does_not_fail_on_not_yet_vendored() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    mock_by_package(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");

    let vex_path = tmp.path().join("vendor-dry.vex.json");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Vendored);
    args.common.dry_run = true;
    args.vex.vex = Some(vex_path.clone());

    let code = run_scrubbed(args).await;
    // Nothing is vendored yet (no manifest, no ledger) — that is the normal
    // state a vendor dry run previews from, not an error. The old behavior
    // generated the VEX for real, hit `manifest_not_found`, and exited 1.
    assert_eq!(
        code, 0,
        "a vendor dry run must not fail for not-yet-vendored state"
    );
    assert!(!vex_path.exists(), "dry run must not write the VEX file");
    // Prove the vendor dry-run path was actually entered (not
    // short-circuited before discovery): batch + patch details were queried.
    let reqs = recorded(&server).await;
    assert!(
        batch_posts(&reqs).len() == 1 && by_package_gets(&reqs) >= 1,
        "vendor dry run must query batch + patch details; batch={}, by_package={}",
        batch_posts(&reqs).len(),
        by_package_gets(&reqs),
    );
}

#[tokio::test]
#[serial]
async fn scan_vendor_dry_run_with_vex_does_not_write_attestation_file() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    mock_by_package(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");

    // A manifest whose sole record WOULD attest successfully: vulnerability
    // metadata for the statement and `--vex-no-verify` below to skip the
    // on-disk hash check, so only the dry-run gate keeps the document off
    // disk.
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        r#"{ "patches": {
            "pkg:npm/in-proc-scan@1.0.0": {
                "uuid": "11111111-1111-4111-8111-111111111111",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {},
                "vulnerabilities": { "GHSA-aaaa-bbbb-cccc": {
                    "cves": ["CVE-2024-0001"], "summary": "s",
                    "severity": "HIGH", "description": "d"
                }},
                "description": "x", "license": "MIT", "tier": "free"
            }
        } }"#,
    )
    .unwrap();
    let before = std::fs::read_to_string(socket.join("manifest.json")).unwrap();

    let vex_path = tmp.path().join("vendor-dry.vex.json");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Vendored);
    args.common.dry_run = true;
    args.vex.vex = Some(vex_path.clone());
    args.vex.vex_no_verify = true;

    let code = run_scrubbed(args).await;
    assert_eq!(code, 0, "vendor dry run with attestable state must exit 0");
    assert!(
        !vex_path.exists(),
        "dry run must not write the VEX file even when generation would succeed"
    );
    // The dry run's non-mutation contract extends to the manifest.
    let after = std::fs::read_to_string(socket.join("manifest.json")).unwrap();
    assert_eq!(
        after, before,
        "vendor dry run must leave the manifest byte-for-byte unchanged"
    );
}

/// The INTERACTIVE arm's twin: `scan --mode vendored --dry-run --vex` without
/// `--json` returns through `embed_vex_human`, which generated (and wrote)
/// the document for real — exit 1 on a not-yet-vendored project, an
/// attestation file on disk otherwise. The dry-run guard lives in the embed
/// helpers, so both output modes must skip.
#[tokio::test]
#[serial]
async fn scan_vendor_dry_run_with_vex_interactive_does_not_fail_or_write() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    mock_by_package(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");

    let vex_path = tmp.path().join("vendor-dry-interactive.vex.json");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.common.json = false;
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Vendored);
    args.common.dry_run = true;
    args.vex.vex = Some(vex_path.clone());

    let code = run_scrubbed(args).await;
    assert_eq!(
        code, 0,
        "an interactive vendor dry run must not fail for not-yet-vendored state"
    );
    assert!(
        !vex_path.exists(),
        "interactive dry run must not write the VEX file"
    );
}

/// `scan --mode agent --json --dry-run --vex`: the JSON apply arm synthesizes its
/// preview and falls through to `embed_vex_into_json` with apply_code 0, so
/// without the guard the dry run generated and wrote the attestation.
#[tokio::test]
#[serial]
async fn scan_apply_json_dry_run_with_vex_does_not_write_attestation() {
    let server = MockServer::start().await;
    mock_batch_one(&server).await;
    mock_by_package(&server).await;

    let tmp = tempfile::tempdir().unwrap();
    write_root_package_json(tmp.path());
    write_npm_package(tmp.path(), "in-proc-scan", "1.0.0");

    // Attestable manifest (same fixture as the vendor twin above): metadata
    // for the statement, `--vex-no-verify` below.
    let socket = tmp.path().join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    std::fs::write(
        socket.join("manifest.json"),
        r#"{ "patches": {
            "pkg:npm/in-proc-scan@1.0.0": {
                "uuid": "11111111-1111-4111-8111-111111111111",
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": {},
                "vulnerabilities": { "GHSA-aaaa-bbbb-cccc": {
                    "cves": ["CVE-2024-0001"], "summary": "s",
                    "severity": "HIGH", "description": "d"
                }},
                "description": "x", "license": "MIT", "tier": "free"
            }
        } }"#,
    )
    .unwrap();

    let vex_path = tmp.path().join("apply-dry.vex.json");
    let mut args = default_args(tmp.path());
    args.common.api_url = Some(server.uri());
    args.mode = Some(socket_patch_cli::commands::scan::ScanMode::Agent);
    args.common.dry_run = true;
    args.vex.vex = Some(vex_path.clone());
    args.vex.vex_no_verify = true;

    let code = run_scrubbed(args).await;
    assert_eq!(code, 0, "apply dry run with attestable state must exit 0");
    assert!(
        !vex_path.exists(),
        "apply dry run must not write the VEX file even when generation would succeed"
    );
}

// ---------------------------------------------------------------------------
// --mode hosted with nothing to redirect: the Maven config an earlier
// release wrote is still healed
// ---------------------------------------------------------------------------

/// The six Trusted Checksums settings as releases up to 5.1.0 wrote them
/// for every project: the directory named through
/// `${session.rootDirectory}`, which stops Maven 3.9.2 to 3.9.8 from
/// starting with `-f` from outside the project.
fn maven_config_of_an_earlier_release() -> String {
    [
        "-Daether.artifactResolver.postProcessor.trustedChecksums=true",
        "-Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256",
        "-Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=false",
        "-Daether.trustedChecksumsSource.summaryFile=true",
        "-Daether.trustedChecksumsSource.summaryFile.basedir=${session.rootDirectory}/.mvn/checksums",
        "-Daether.trustedChecksumsSource.summaryFile.originAware=false",
        "",
    ]
    .join("\n")
}

/// A project hosted mode wired once, whose patched dependency has since
/// been bumped past the patch: a crawled package (so the scan reaches the
/// redirect step), no patch for it, a `pom.xml` and the config an earlier
/// release left behind.
fn project_with_a_stale_maven_config(root: &Path) {
    write_root_package_json(root);
    write_npm_package(root, "in-proc-scan", "1.0.0");
    std::fs::write(
        root.join("pom.xml"),
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  \
         <modelVersion>4.0.0</modelVersion>\n  <groupId>t</groupId>\n  \
         <artifactId>app</artifactId>\n  <version>1</version>\n</project>\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join(".mvn")).unwrap();
    std::fs::write(
        root.join(".mvn/maven.config"),
        maven_config_of_an_earlier_release(),
    )
    .unwrap();
}

/// A hosted scan that finds no patch to redirect still respells that line:
/// without it a project whose only patched dependency was bumped would
/// keep, for ever, a line that stops some Maven 3.9 builds from starting.
/// A dry run previews and writes nothing. The same scan in a project whose
/// config needs no heal touches nothing, `.socket/` included.
#[tokio::test]
#[serial]
async fn scan_hosted_with_nothing_to_redirect_heals_the_maven_config() {
    use socket_patch_cli::commands::scan::ScanMode;
    // The project has a pom: keep the machine's Maven repository and JVM
    // caches out of the crawl.
    let _no_jvm_caches = NoJvmCaches::new();
    let m2 = tempfile::tempdir().unwrap();
    std::env::set_var("MAVEN_REPO_LOCAL", m2.path());
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;
    let earlier = maven_config_of_an_earlier_release();
    let healed = earlier.replace(
        "${session.rootDirectory}",
        "${maven.multiModuleProjectDirectory}",
    );
    assert_ne!(healed, earlier);
    let args_for = |root: &Path, dry_run: bool| {
        let mut args = default_args(root);
        args.common.api_url = Some(server.uri());
        args.common.dry_run = dry_run;
        args.mode = Some(ScanMode::Hosted);
        args
    };
    let config = |root: &Path| std::fs::read_to_string(root.join(".mvn/maven.config")).unwrap();

    // Dry: nothing written, no lock taken.
    let tmp = tempfile::tempdir().unwrap();
    project_with_a_stale_maven_config(tmp.path());
    assert_eq!(run_scrubbed(args_for(tmp.path(), true)).await, 0);
    assert_eq!(config(tmp.path()), earlier);
    assert!(!tmp.path().join(".socket").exists());

    // Wet: the one line is respelled, every other byte of the project kept.
    assert_eq!(run_scrubbed(args_for(tmp.path(), false)).await, 0);
    assert_eq!(config(tmp.path()), healed);
    assert!(
        !batch_posts(&recorded(&server).await).is_empty(),
        "the scan reached the patch API and found nothing to redirect"
    );
    // And again: nothing left to do.
    assert_eq!(run_scrubbed(args_for(tmp.path(), false)).await, 0);
    assert_eq!(config(tmp.path()), healed);

    // A config with nothing to heal: the run reads it and touches nothing.
    let settled = tempfile::tempdir().unwrap();
    project_with_a_stale_maven_config(settled.path());
    std::fs::write(settled.path().join(".mvn/maven.config"), &healed).unwrap();
    assert_eq!(run_scrubbed(args_for(settled.path(), false)).await, 0);
    assert_eq!(config(settled.path()), healed);
    assert!(
        !settled.path().join(".socket").exists(),
        "a run with nothing to write takes no lock"
    );
}

/// The same for the repository filter's directory line, here with no
/// Trusted Checksums block beside it: the scan that redirects nothing
/// reads the config for that line alone and respells it, so it does not go
/// on stopping Maven 3.9.2 to 3.9.8 from starting with `-f` from outside
/// the project.
#[tokio::test]
#[serial]
async fn scan_hosted_with_nothing_to_redirect_heals_the_maven_filter_line() {
    use socket_patch_cli::commands::scan::ScanMode;
    let _no_jvm_caches = NoJvmCaches::new();
    let m2 = tempfile::tempdir().unwrap();
    std::env::set_var("MAVEN_REPO_LOCAL", m2.path());
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;
    let lines = |property: &str| {
        format!(
            "-B\n-Daether.remoteRepositoryFilter.prefixes=true\n\
             -Daether.remoteRepositoryFilter.prefixes.basedir={property}/.mvn/socket-patch\n"
        )
    };
    let earlier = lines("${session.rootDirectory}");
    let healed = lines("${maven.multiModuleProjectDirectory}");
    let args_for = |root: &Path, dry_run: bool| {
        let mut args = default_args(root);
        args.common.api_url = Some(server.uri());
        args.common.dry_run = dry_run;
        args.mode = Some(ScanMode::Hosted);
        args
    };
    let config = |root: &Path| std::fs::read_to_string(root.join(".mvn/maven.config")).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    project_with_a_stale_maven_config(tmp.path());
    std::fs::write(tmp.path().join(".mvn/maven.config"), &earlier).unwrap();
    // Dry: nothing written, no lock taken.
    assert_eq!(run_scrubbed(args_for(tmp.path(), true)).await, 0);
    assert_eq!(config(tmp.path()), earlier);
    assert!(!tmp.path().join(".socket").exists());
    // Wet: the one line is respelled, and a second run has nothing to do.
    assert_eq!(run_scrubbed(args_for(tmp.path(), false)).await, 0);
    assert_eq!(config(tmp.path()), healed);
    assert_eq!(run_scrubbed(args_for(tmp.path(), false)).await, 0);
    assert_eq!(config(tmp.path()), healed);

    // This project's own spelling: the run reads it and touches nothing.
    let settled = tempfile::tempdir().unwrap();
    project_with_a_stale_maven_config(settled.path());
    std::fs::write(settled.path().join(".mvn/maven.config"), &healed).unwrap();
    assert_eq!(run_scrubbed(args_for(settled.path(), false)).await, 0);
    assert_eq!(config(settled.path()), healed);
    assert!(
        !settled.path().join(".socket").exists(),
        "a run with nothing to write takes no lock"
    );
}

/// The heal is never a reason to fail a run that has nothing else to do:
/// while another run holds the write lock the line is left for the next
/// scan, and the scan still exits 0.
#[tokio::test]
#[serial]
async fn scan_hosted_heal_waits_when_the_lock_is_held() {
    use socket_patch_cli::commands::scan::ScanMode;
    let _no_jvm_caches = NoJvmCaches::new();
    let m2 = tempfile::tempdir().unwrap();
    std::env::set_var("MAVEN_REPO_LOCAL", m2.path());
    let server = MockServer::start().await;
    mock_batch_empty(&server).await;
    let earlier = maven_config_of_an_earlier_release();
    let tmp = tempfile::tempdir().unwrap();
    project_with_a_stale_maven_config(tmp.path());
    let run_once = || {
        let mut args = default_args(tmp.path());
        args.common.api_url = Some(server.uri());
        args.mode = Some(ScanMode::Hosted);
        run_scrubbed(args)
    };
    let config = || std::fs::read_to_string(tmp.path().join(".mvn/maven.config")).unwrap();
    {
        let _held = socket_patch_core::patch::apply_lock::acquire(
            &tmp.path().join(".socket"),
            std::time::Duration::ZERO,
        )
        .expect("take the lock");
        assert_eq!(run_once().await, 0, "a held lock does not fail the scan");
        assert_eq!(config(), earlier, "and the line waits");
    }
    // Released: the next scan heals it.
    assert_eq!(run_once().await, 0);
    assert_ne!(config(), earlier);
    assert!(config().contains("${maven.multiModuleProjectDirectory}/.mvn/checksums"));
}
