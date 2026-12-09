//! A project on a paid patch, scanned by a caller that cannot download
//! paid patches (no token, an expired one, a fork's CI job): the lookup
//! still lists the recorded patch, so the scan keeps it. It moves the
//! package only to a patch that outranks the recorded one on a real rung,
//! never to a free patch that fixes less.

use std::path::Path;

use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common::envelope::{
    assert_envelope_invariants, event_triples, events, parse_json_envelope,
};
use crate::common::git_sha256;
use crate::scan_fixture::*;

/// The recorded patch: paid, both advisories.
const PAID: &str = "33333333-3333-4333-8333-333333333333";
/// A free patch for the critical advisory alone, published earlier.
const FREE: &str = "11111111-1111-4111-8111-111111111111";
const GHSA_CRITICAL: &str = "GHSA-aaaa-aaaa-aaaa";
const GHSA_HIGH: &str = "GHSA-bbbb-bbbb-bbbb";

/// What the patch service lists for the package: `(uuid, tier, publish
/// date, advisories as (id, severity))`.
type Listed<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, &'a str)]);

const PAID_MERGED: Listed<'static> = (
    PAID,
    "paid",
    "2026-03-01T00:00:00Z",
    &[(GHSA_CRITICAL, "critical"), (GHSA_HIGH, "high")],
);
const FREE_SINGLE: Listed<'static> = (
    FREE,
    "free",
    "2026-01-01T00:00:00Z",
    &[(GHSA_CRITICAL, "critical")],
);

/// The batch and by-package answers for `MINIMIST`. The service lists a
/// paid patch to every caller and says in `canAccessPaidPatches` whether
/// this one may download it.
async fn mount_listing(mock: &MockServer, listed: &[Listed<'_>], can_access_paid: bool) {
    let batch: Vec<Value> = listed
        .iter()
        .map(|(uuid, tier, _, advisories)| {
            let ids: Vec<&str> = advisories.iter().map(|(id, _)| *id).collect();
            json!({
                "uuid": uuid, "purl": MINIMIST, "tier": tier,
                "cveIds": [], "ghsaIds": ids,
                "severity": advisories[0].1, "title": "paid record fixture"
            })
        })
        .collect();
    mount_batch(
        mock,
        json!([{ "purl": MINIMIST, "patches": batch }]),
        can_access_paid,
    )
    .await;
    let by_package: Vec<Value> = listed
        .iter()
        .map(|(uuid, tier, published, advisories)| {
            let vulnerabilities: serde_json::Map<String, Value> = advisories
                .iter()
                .map(|(id, severity)| {
                    (
                        (*id).to_string(),
                        json!({ "cves": [], "summary": "s", "severity": severity, "description": "d" }),
                    )
                })
                .collect();
            json!({
                "uuid": uuid, "purl": MINIMIST, "publishedAt": published,
                "description": "paid record fixture", "license": "MIT",
                "tier": tier, "vulnerabilities": vulnerabilities,
            })
        })
        .collect();
    mount_by_package_body(
        mock,
        MINIMIST,
        json!({ "patches": by_package, "canAccessPaidPatches": can_access_paid }),
    )
    .await;
}

/// The view of `listed`, turning `index.js` from `before\n` into `after`.
async fn mount_patch_view(mock: &MockServer, listed: Listed<'_>, after: &[u8]) {
    use base64::Engine as _;
    let (uuid, tier, published, advisories) = listed;
    let vulnerabilities: serde_json::Map<String, Value> = advisories
        .iter()
        .map(|(id, severity)| {
            (
                (*id).to_string(),
                json!({ "cves": [], "summary": "s", "severity": severity, "description": "d" }),
            )
        })
        .collect();
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG_SLUG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uuid": uuid, "purl": MINIMIST, "publishedAt": published,
            "files": { "package/index.js": {
                "beforeHash": git_sha256(b"before\n"),
                "afterHash": git_sha256(after),
                "blobContent": base64::engine::general_purpose::STANDARD.encode(after),
                "beforeBlobContent": base64::engine::general_purpose::STANDARD.encode(b"before\n"),
            } },
            "vulnerabilities": vulnerabilities,
            "description": "paid record fixture", "license": "MIT", "tier": tier,
        })))
        .mount(mock)
        .await;
}

/// The view of a patch this caller may not download.
async fn mount_forbidden_view(mock: &MockServer, uuid: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG_SLUG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(403))
        .mount(mock)
        .await;
}

fn run_json(cwd: &Path, api_url: &str, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["--json"];
    args.extend_from_slice(extra);
    let (code, stdout, _) = run_scan_api(cwd, api_url, &args);
    let v = parse_json_envelope(&stdout);
    assert_envelope_invariants(&v, "scan");
    (code, v)
}

fn index_js(root: &Path) -> String {
    std::fs::read_to_string(root.join("node_modules/minimist/index.js")).unwrap()
}

fn recorded_uuid(root: &Path) -> String {
    read_manifest(root)["patches"][MINIMIST]["uuid"]
        .as_str()
        .expect("a record for minimist")
        .to_string()
}

/// A project whose manifest records the paid patch, applied: the scan of
/// a caller with paid access.
async fn project_on_the_paid_patch() -> tempfile::TempDir {
    let paid_api = MockServer::start().await;
    mount_listing(&paid_api, &[PAID_MERGED, FREE_SINGLE], true).await;
    mount_patch_view(&paid_api, PAID_MERGED, b"paid\n").await;
    let tmp = minimist_project(b"before\n");
    let (code, stdout, stderr) = run_scan_agent(tmp.path(), &paid_api.uri(), &[]);
    assert_eq!(code, 0, "stdout={stdout}; stderr={stderr}");
    assert_eq!(recorded_uuid(tmp.path()), PAID);
    assert_eq!(index_js(tmp.path()), "paid\n");
    tmp
}

/// What a caller without paid access is answered: the same listing, the
/// free patch's view, and a refusal for the paid one's.
async fn api_without_paid_access(listed: &[Listed<'_>]) -> MockServer {
    let free_api = MockServer::start().await;
    mount_listing(&free_api, listed, false).await;
    mount_patch_view(&free_api, FREE_SINGLE, b"free\n").await;
    mount_forbidden_view(&free_api, PAID).await;
    free_api
}

/// Agent mode: the manifest records the paid patch and the installed copy
/// holds it. A scan without paid access leaves both, reports no update and
/// asks for no patch it cannot download.
#[tokio::test]
async fn an_agent_scan_without_paid_access_keeps_the_recorded_paid_patch() {
    let tmp = project_on_the_paid_patch().await;
    let manifest_before = std::fs::read(tmp.path().join(".socket/manifest.json")).unwrap();
    let free_api = api_without_paid_access(&[PAID_MERGED, FREE_SINGLE]).await;

    let (code, v) = run_json(tmp.path(), &free_api.uri(), &["--mode", "agent"]);

    assert_eq!(
        recorded_uuid(tmp.path()),
        PAID,
        "the free patch fixes one advisory of the recorded patch's two: {v:#}"
    );
    assert_eq!(index_js(tmp.path()), "paid\n", "{v:#}");
    assert_eq!(
        std::fs::read(tmp.path().join(".socket/manifest.json")).unwrap(),
        manifest_before,
        "the manifest is not rewritten"
    );
    assert_eq!((code, &v["status"]), (0, &json!("success")), "{v:#}");
    assert_eq!(v["updates"], json!([]), "no newer patch is on offer: {v:#}");
    assert!(
        events(&v).iter().all(|e| e["uuid"] != FREE),
        "no event names the free patch: {v:#}"
    );
    assert_eq!(
        event_triples(&v)
            .into_iter()
            .map(|(_, action, code)| (action, code))
            .collect::<Vec<_>>(),
        [
            ("skipped".to_string(), "already_in_manifest".to_string()),
            ("skipped".to_string(), "already_patched".to_string()),
        ],
        "the recorded patch is re-confirmed: {v:#}"
    );
    assert_eq!(
        view_gets(&recorded(&free_api).await),
        0,
        "the kept patch is applied from its record, not downloaded again"
    );

    // The human run says nothing of a newer patch.
    let (code, stdout, stderr) = run_scan_agent(tmp.path(), &free_api.uri(), &[]);
    assert_eq!(code, 0, "stdout={stdout}; stderr={stderr}");
    assert!(
        !stdout.contains("newer patch"),
        "stdout={stdout}; stderr={stderr}"
    );
    assert_eq!(recorded_uuid(tmp.path()), PAID);
    assert_eq!(index_js(tmp.path()), "paid\n");

    // A reinstall puts the published file back. The scan re-applies the
    // recorded patch from its record and blobs, as `apply` does.
    write_npm_package(tmp.path(), "minimist", "1.2.2", b"before\n");
    let (code, v) = run_json(tmp.path(), &free_api.uri(), &["--mode", "agent"]);
    assert_eq!((code, &v["status"]), (0, &json!("success")), "{v:#}");
    assert_eq!(index_js(tmp.path()), "paid\n", "{v:#}");
    assert_eq!(recorded_uuid(tmp.path()), PAID, "{v:#}");
    assert_eq!(view_gets(&recorded(&free_api).await), 0, "{v:#}");

    // `--sync` prunes nothing of the kept patch: its record and its blobs
    // are what `apply` and `vex` read.
    let blobs = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(tmp.path().join(".socket/blobs"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let blobs_before = blobs();
    assert!(!blobs_before.is_empty());
    let (code, v) = run_json(tmp.path(), &free_api.uri(), &["--mode", "agent", "--sync"]);
    assert_eq!((code, &v["status"]), (0, &json!("success")), "{v:#}");
    assert_eq!(blobs(), blobs_before, "{v:#}");
    assert_eq!(
        std::fs::read(tmp.path().join(".socket/manifest.json")).unwrap(),
        manifest_before,
        "{v:#}"
    );
    assert_eq!(index_js(tmp.path()), "paid\n", "{v:#}");
}

/// The project does not hold the recorded patch's files (`.socket/blobs`
/// is not committed) and the installed copy is the published one. The
/// scan re-applies the record as `apply` does, so it fails as `apply`
/// does when the files cannot be downloaded: it does not swap in the free
/// patch, and it does not report a package it left unpatched as done.
#[tokio::test]
async fn an_agent_scan_fails_like_apply_when_the_kept_patch_has_no_files() {
    let tmp = project_on_the_paid_patch().await;
    let manifest_before = std::fs::read(tmp.path().join(".socket/manifest.json")).unwrap();
    let free_api = api_without_paid_access(&[PAID_MERGED, FREE_SINGLE]).await;
    std::fs::remove_dir_all(tmp.path().join(".socket/blobs")).unwrap();
    write_npm_package(tmp.path(), "minimist", "1.2.2", b"before\n");

    let (code, v) = run_json(tmp.path(), &free_api.uri(), &["--mode", "agent"]);

    assert_eq!((code, &v["status"]), (1, &json!("partialFailure")), "{v:#}");
    assert_eq!(
        event_triples(&v)
            .into_iter()
            .map(|(_, action, code)| (action, code))
            .collect::<Vec<_>>(),
        [
            ("skipped".to_string(), "already_in_manifest".to_string()),
            ("failed".to_string(), "sources_download_failed".to_string()),
        ],
        "{v:#}"
    );
    assert_eq!(v["updates"], json!([]), "{v:#}");
    assert_eq!(
        std::fs::read(tmp.path().join(".socket/manifest.json")).unwrap(),
        manifest_before,
        "{v:#}"
    );
    assert_eq!(index_js(tmp.path()), "before\n", "{v:#}");
}

/// The recorded patch is a hosted pin, and the run is an agent scan: the
/// manifest holds nothing to re-apply it from. The row is left out, so
/// the run neither asks for a patch it cannot download nor applies the
/// free patch in place over a package the lock pins to the paid one.
#[tokio::test]
async fn an_agent_scan_leaves_a_kept_patch_the_manifest_does_not_record() {
    let free_api = api_without_paid_access(&[PAID_MERGED, FREE_SINGLE]).await;
    let tmp = minimist_project(b"before\n");
    seed_hosted_pin(tmp.path(), MINIMIST, PAID);
    let lock_before = std::fs::read(tmp.path().join("package-lock.json")).unwrap();

    let (code, v) = run_json(tmp.path(), &free_api.uri(), &["--mode", "agent"]);

    assert_eq!((code, &v["status"]), (0, &json!("success")), "{v:#}");
    assert!(
        events(&v)
            .iter()
            .all(|e| e["uuid"] != FREE && e["uuid"] != PAID && e["action"] != "failed"),
        "{v:#}"
    );
    assert_eq!(v["updates"], json!([]), "{v:#}");
    assert_eq!(index_js(tmp.path()), "before\n", "{v:#}");
    assert_eq!(
        std::fs::read(tmp.path().join("package-lock.json")).unwrap(),
        lock_before
    );
    assert!(!tmp.path().join(".socket/manifest.json").exists(), "{v:#}");
    assert_eq!(view_gets(&recorded(&free_api).await), 0, "{v:#}");
}

/// The recorded patch is kept, not frozen: a free patch that outranks it
/// on a real rung (here a later publish date for the same advisories)
/// still replaces it.
#[tokio::test]
async fn an_agent_scan_without_paid_access_still_takes_a_free_patch_that_outranks_the_record() {
    let tmp = project_on_the_paid_patch().await;
    let newer_free: Listed<'_> = (
        FREE,
        "free",
        "2026-06-01T00:00:00Z",
        &[(GHSA_CRITICAL, "critical"), (GHSA_HIGH, "high")],
    );
    let free_api = api_without_paid_access(&[PAID_MERGED, newer_free]).await;

    let (code, v) = run_json(tmp.path(), &free_api.uri(), &["--mode", "agent"]);

    assert_eq!(code, 0, "{v:#}");
    assert_eq!(recorded_uuid(tmp.path()), FREE, "{v:#}");
    assert_eq!(index_js(tmp.path()), "free\n", "{v:#}");
    assert_eq!(
        v["updates"],
        json!([{ "purl": MINIMIST, "oldUuid": PAID, "newUuid": FREE }]),
        "{v:#}"
    );
}

/// Hosted mode: the lockfile pins the paid patch. A scan without paid
/// access leaves the pin and reports no update.
#[tokio::test]
async fn a_hosted_scan_without_paid_access_keeps_the_pin_of_a_paid_patch() {
    let free_api = MockServer::start().await;
    mount_listing(&free_api, &[PAID_MERGED, FREE_SINGLE], false).await;
    let grant = |uuid: &str| {
        format!("https://patch.socket.dev/patch/npm/minimist/1.2.2/tok/{uuid}/minimist-1.2.2.tgz")
    };
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG_SLUG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": {
                PAID: {
                    "status": "forbidden", "url": null, "purl": MINIMIST,
                    "artifacts": [], "registryOverride": null
                },
                FREE: {
                    "status": "granted", "url": grant(FREE), "purl": MINIMIST,
                    "artifacts": [{
                        "kind": "tarball", "url": grant(FREE),
                        "integrity": {
                            "sha512": "sha512-FREEfreeFREEfree0123456789==",
                            "sha1": "5ba15ba15ba15ba15ba15ba15ba15ba15ba15ba1"
                        }
                    }],
                    "registryOverride": null
                }
            }
        })))
        .mount(&free_api)
        .await;
    let tmp = minimist_project(b"x\n");
    seed_hosted_pin(tmp.path(), MINIMIST, PAID);
    let lock = tmp.path().join("package-lock.json");
    let lock_before = std::fs::read_to_string(&lock).unwrap();

    let (code, v) = run_json(tmp.path(), &free_api.uri(), &[]);

    assert_eq!(
        std::fs::read_to_string(&lock).unwrap(),
        lock_before,
        "the lock still pins the paid patch: {v:#}"
    );
    assert_eq!((code, &v["status"]), (0, &json!("success")), "{v:#}");
    assert_eq!(v["updates"], json!([]), "no newer patch is on offer: {v:#}");
    assert_eq!(
        event_triples(&v),
        [(
            MINIMIST.to_string(),
            "skipped".to_string(),
            "forbidden".to_string()
        )],
        "the run says this caller may not fetch the pinned patch: {v:#}"
    );

    let (code, stdout, stderr) = run_scan_api(tmp.path(), &free_api.uri(), &[]);
    assert_eq!(code, 0, "stdout={stdout}; stderr={stderr}");
    assert!(
        !stdout.contains("newer patch"),
        "stdout={stdout}; stderr={stderr}"
    );
    assert_eq!(std::fs::read_to_string(&lock).unwrap(), lock_before);
}

/// Vendored mode: the vendor ledger records the paid patch. A scan without
/// paid access leaves the ledger and reports no update.
#[tokio::test]
async fn a_vendored_scan_without_paid_access_keeps_the_vendored_paid_patch() {
    let free_api = api_without_paid_access(&[PAID_MERGED, FREE_SINGLE]).await;
    let tmp = minimist_project(b"x\n");
    let ledger = tmp.path().join(".socket/vendor/state.json");
    std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
    let state = json!({
        "version": 1,
        "entries": { MINIMIST: {
            "ecosystem": "npm", "basePurl": MINIMIST, "uuid": PAID,
            "artifact": { "path": format!(".socket/vendor/npm/{PAID}/minimist-1.2.2.tgz") },
            "wiring": [],
        } }
    });
    std::fs::write(&ledger, serde_json::to_string_pretty(&state).unwrap()).unwrap();
    let ledger_before = std::fs::read(&ledger).unwrap();

    let (code, v) = run_json(tmp.path(), &free_api.uri(), &["--mode", "vendored"]);

    assert_eq!(v["updates"], json!([]), "no newer patch is on offer: {v:#}");
    assert!(
        events(&v).iter().all(|e| e["uuid"] != FREE),
        "no event names the free patch: {v:#}"
    );
    assert_eq!(std::fs::read(&ledger).unwrap(), ledger_before, "{v:#}");
    assert_eq!(view_gets(&recorded(&free_api).await), 0, "{v:#}");
    assert_eq!((code, &v["status"]), (0, &json!("success")), "{v:#}");
}
