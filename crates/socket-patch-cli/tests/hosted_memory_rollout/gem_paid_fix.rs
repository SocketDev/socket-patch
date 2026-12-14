//! A gem the Bundler lock names as platform builds, on a paid fix, scanned
//! by a caller that cannot download paid patches (no token, an expired
//! one, a fork's CI job). Each platform gem of a fix has a patch of its
//! own, and the project records one uuid for the gem, so the builds are
//! settled together: the lookup still lists the recorded fix, and the gem
//! moves only to a fix that outranks it, never to a free fix that fixes
//! less.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use crate::common::{describe, run_disk_dry_mode, run_disk_with, ORG};

const TOKEN: &str = "11111111-1111-1111-1111-111111111111";
const P_SRC: &str = "77777777-7777-4777-8777-777777777777";
const P_DARWIN: &str = "77777777-7777-4777-8777-77777777777a";
const P_LINUX: &str = "77777777-7777-4777-8777-77777777777b";
const F_SRC: &str = "11111111-aaaa-4aaa-8aaa-111111111111";
const F_DARWIN: &str = "11111111-aaaa-4aaa-8aaa-11111111111a";
const F_LINUX: &str = "11111111-aaaa-4aaa-8aaa-11111111111b";

const RUBY: &str = "pkg:gem/nokogiri@1.18.10?platform=ruby";
const DARWIN: &str = "pkg:gem/nokogiri@1.18.10?platform=arm64-darwin";
const LINUX: &str = "pkg:gem/nokogiri@1.18.10?platform=x86_64-linux-gnu";

#[derive(Clone)]
struct Listed {
    uuid: &'static str,
    purl: &'static str,
    tier: &'static str,
    published: &'static str,
    advisories: Vec<(&'static str, &'static str)>,
    source: Option<&'static str>,
    sha: &'static str,
}

fn paid_fix() -> Vec<Listed> {
    let adv = vec![
        ("GHSA-aaaa-aaaa-aaaa", "critical"),
        ("GHSA-bbbb-bbbb-bbbb", "high"),
    ];
    let l = |uuid, purl, source, sha| Listed {
        uuid,
        purl,
        tier: "paid",
        published: "2026-03-01T00:00:00Z",
        advisories: adv.clone(),
        source,
        sha,
    };
    vec![
        l(
            P_SRC,
            RUBY,
            None,
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        ),
        l(
            P_DARWIN,
            DARWIN,
            Some(P_SRC),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        l(
            P_LINUX,
            LINUX,
            Some(P_SRC),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
    ]
}

/// A free fix for the critical advisory alone, published earlier: no
/// newer patch for a project on [`paid_fix`].
fn free_fix() -> Vec<Listed> {
    free_fix_of(vec![("GHSA-aaaa-aaaa-aaaa", "critical")])
}

/// A free fix for both advisories of [`paid_fix`] and one more: it
/// outranks the paid fix on the advisory count.
fn broader_free_fix() -> Vec<Listed> {
    free_fix_of(vec![
        ("GHSA-aaaa-aaaa-aaaa", "critical"),
        ("GHSA-bbbb-bbbb-bbbb", "high"),
        ("GHSA-cccc-cccc-cccc", "medium"),
    ])
}

fn free_fix_of(adv: Vec<(&'static str, &'static str)>) -> Vec<Listed> {
    let l = |uuid, purl, source, sha| Listed {
        uuid,
        purl,
        tier: "free",
        published: "2026-01-01T00:00:00Z",
        advisories: adv.clone(),
        source,
        sha,
    };
    vec![
        l(
            F_SRC,
            RUBY,
            None,
            "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface",
        ),
        l(
            F_DARWIN,
            DARWIN,
            Some(F_SRC),
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ),
        l(
            F_LINUX,
            LINUX,
            Some(F_SRC),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        ),
    ]
}

fn index_url(server: &str, uuid: &str) -> String {
    format!("{server}/patch-registry/gem/{TOKEN}/{uuid}/")
}

struct Batch(Vec<Listed>, bool);
impl Respond for Batch {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let mut packages = Vec::new();
        for component in body["components"].as_array().into_iter().flatten() {
            let Some(purl) = component["purl"].as_str() else {
                continue;
            };
            if !purl.starts_with("pkg:gem/nokogiri@1.18.10") {
                continue;
            }
            let patches: Vec<Value> = self
                .0
                .iter()
                .map(|p| {
                    let ids: Vec<&str> = p.advisories.iter().map(|(id, _)| *id).collect();
                    json!({
                        "uuid": p.uuid, "purl": p.purl, "tier": p.tier, "cveIds": [],
                        "ghsaIds": ids, "severity": p.advisories[0].1, "title": "probe"
                    })
                })
                .collect();
            packages.push(json!({ "purl": purl, "patches": patches }));
        }
        ResponseTemplate::new(200)
            .set_body_json(json!({ "packages": packages, "canAccessPaidPatches": self.1 }))
    }
}

struct ByPackage(Vec<Listed>, bool);
impl Respond for ByPackage {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let raw = request.url.path();
        let patches: Vec<Value> = if raw.contains("nokogiri") {
            self.0
                .iter()
                .map(|p| {
                    let vulnerabilities: serde_json::Map<String, Value> = p
                        .advisories
                        .iter()
                        .map(|(id, severity)| {
                            (
                                (*id).to_string(),
                                json!({ "cves": [], "summary": "s", "severity": severity, "description": "d" }),
                            )
                        })
                        .collect();
                    json!({
                        "uuid": p.uuid, "purl": p.purl, "publishedAt": p.published,
                        "description": "probe", "license": "MIT", "tier": p.tier,
                        "vulnerabilities": vulnerabilities,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({ "patches": patches, "canAccessPaidPatches": self.1 }))
    }
}

/// `forbidden_names_source`: whether a refused reference still states
/// `rebuiltFromUuid`.
struct References(Vec<Listed>, bool, String, bool);
impl Respond for References {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let mut results = serde_json::Map::new();
        for uuid in body["uuids"].as_array().into_iter().flatten() {
            let Some(uuid) = uuid.as_str() else { continue };
            let Some(p) = self.0.iter().find(|p| p.uuid == uuid) else {
                continue;
            };
            let reference = if p.tier == "paid" && !self.1 {
                json!({
                    "status": "forbidden", "url": null, "purl": null,
                    "rebuiltFromUuid": if self.3 { json!(p.source) } else { Value::Null },
                    "artifacts": [], "registryOverride": null
                })
            } else {
                let index = index_url(&self.2, p.uuid);
                let token = match p.purl.split_once("platform=") {
                    Some((_, "ruby")) | None => "1.18.10".to_string(),
                    Some((_, platform)) => format!("1.18.10-{platform}"),
                };
                let url = format!("{index}gems/nokogiri-{token}.gem");
                json!({
                    "status": "granted", "url": url, "purl": null,
                    "rebuiltFromUuid": p.source,
                    "artifacts": [{ "kind": "tarball", "url": url, "integrity": { "sha256": p.sha } }],
                    "registryOverride": {
                        "kind": "rubygems-compact-index",
                        "indexUrl": index,
                        "identifiers": {
                            "name": "nokogiri", "version": "1.18.10",
                            "gemChecksumSha256": p.sha
                        }
                    }
                })
            };
            results.insert(uuid.to_string(), reference);
        }
        ResponseTemplate::new(200).set_body_json(json!({ "results": results }))
    }
}

async fn mount(server: &MockServer, listed: &[Listed], paid: bool, forbidden_names_source: bool) {
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(Batch(listed.to_vec(), paid))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ByPackage(listed.to_vec(), paid))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(References(
            listed.to_vec(),
            paid,
            server.uri(),
            forbidden_names_source,
        ))
        .mount(server)
        .await;
    // The registry of every patch lists the members of its fix.
    for patch in listed {
        let fix = patch.source.unwrap_or(patch.uuid);
        let mut body = String::from("---\n");
        for member in listed.iter().filter(|m| m.source.unwrap_or(m.uuid) == fix) {
            let token = match member.purl.split_once("platform=") {
                Some((_, "ruby")) | None => "1.18.10".to_string(),
                Some((_, platform)) => format!("1.18.10-{platform}"),
            };
            body.push_str(&format!("{token} |checksum:{}\n", member.sha));
        }
        Mock::given(method("GET"))
            .and(path(format!(
                "/patch-registry/gem/{TOKEN}/{}/info/nokogiri",
                patch.uuid
            )))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(server)
            .await;
    }
}

/// A lock that takes both nokogiri builds from the registry of `uuid`.
fn pinned_project(
    server: &str,
    uuid: &str,
    darwin: &str,
    linux: &str,
) -> BTreeMap<String, Vec<u8>> {
    let remote = index_url(server, uuid);
    let gemfile = format!(
        "source \"https://rubygems.org\"\n\ngem \"nokogiri\", \"1.18.10\", source: \"{remote}\"\ngem \"puma\", \"6.0.0\"\n"
    );
    let lock = format!(
        "GEM\n  remote: {remote}\n  specs:\n    nokogiri (1.18.10-arm64-darwin)\n      racc (~> 1.4)\n    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.0.0)\n    racc (1.8.1)\n\nPLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\nDEPENDENCIES\n  nokogiri (= 1.18.10)!\n  puma (= 6.0.0)\n\nCHECKSUMS\n  nokogiri (1.18.10-arm64-darwin) sha256={darwin}\n  nokogiri (1.18.10-x86_64-linux-gnu) sha256={linux}\n  puma (6.0.0) sha256=1111111111111111111111111111111111111111111111111111111111111111\n  racc (1.8.1) sha256=5555555555555555555555555555555555555555555555555555555555555555\n\nBUNDLED WITH\n  4.0.15\n"
    );
    let mut files = BTreeMap::new();
    files.insert("Gemfile".to_string(), gemfile.into_bytes());
    files.insert("Gemfile.lock".to_string(), lock.into_bytes());
    files
}

fn on_paid(server: &str) -> BTreeMap<String, Vec<u8>> {
    pinned_project(
        server,
        P_SRC,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
}

fn listed_with(free: Vec<Listed>) -> Vec<Listed> {
    paid_fix().into_iter().chain(free).collect()
}

fn text(files: &BTreeMap<String, Vec<u8>>, name: &str) -> String {
    String::from_utf8(files[name].clone()).unwrap()
}

/// The hosted scan of a caller without paid access leaves the project on
/// the paid fix, whether or not the refused references of that fix still
/// say which patch each was built from (`forbidden_names_source`).
async fn hosted_scan_keeps_the_paid_fix(forbidden_names_source: bool) {
    let server = MockServer::start().await;
    mount(
        &server,
        &listed_with(free_fix()),
        false,
        forbidden_names_source,
    )
    .await;
    let files = on_paid(&server.uri());

    let run = run_disk_with(
        &server,
        &files,
        false,
        &["--patch-server-url", &server.uri()],
    );

    assert!(
        run.changed.is_empty(),
        "the lock moved off the paid fix: updates={} rollout={}\n{}",
        run.envelope["updates"],
        run.envelope["rollout"]["counts"],
        describe(&run.changed)
    );
    assert_eq!(run.envelope["updates"], json!([]), "{:#}", run.envelope);
    assert_eq!(
        run.envelope["rollout"]["counts"]["upgrade"], 0,
        "{:#}",
        run.envelope
    );
    assert_eq!(run.envelope["status"], "success", "{:#}", run.envelope);
    // The run says this caller may not fetch the pinned fix, and names
    // no patch of the free one.
    let events = run.envelope["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !events.is_empty()
            && events
                .iter()
                .all(|e| e["action"] == "skipped" && e["errorCode"] == "forbidden"),
        "{:#}",
        run.envelope
    );
    assert!(
        !names_the_free_fix(&run.envelope),
        "no event names the free fix: {:#}",
        run.envelope
    );
    // Both advisories still count as fixed.
    assert_eq!(
        run.envelope["packages"][0]["unfixedIds"],
        json!([]),
        "{:#}",
        run.envelope
    );
}

/// The lock takes both builds from the registry of the paid fix. A free
/// fix for one of its two advisories is no newer patch: the lock stays.
#[tokio::test]
async fn a_hosted_scan_without_paid_access_keeps_a_platform_gem_on_its_paid_fix() {
    hosted_scan_keeps_the_paid_fix(true).await;
}

/// The same when a refused reference says nothing of the fix it belongs
/// to: the pinned patch itself is still listed.
#[tokio::test]
async fn a_hosted_scan_keeps_the_paid_fix_when_refused_references_name_no_source() {
    hosted_scan_keeps_the_paid_fix(false).await;
}

/// The control: with paid access the same project is in sync.
#[tokio::test]
async fn a_hosted_scan_with_paid_access_finds_the_platform_gem_in_sync() {
    let server = MockServer::start().await;
    mount(&server, &listed_with(free_fix()), true, true).await;
    let files = on_paid(&server.uri());

    let run = run_disk_with(
        &server,
        &files,
        false,
        &["--patch-server-url", &server.uri()],
    );

    assert!(run.changed.is_empty(), "{}", describe(&run.changed));
    assert_eq!(run.envelope["updates"], json!([]), "{:#}", run.envelope);
    assert_eq!(
        run.envelope["rollout"]["counts"]["already"], 3,
        "{:#}",
        run.envelope
    );
}

/// The other control: a free fix that outranks the paid one (it fixes
/// both advisories and one more) still replaces it.
#[tokio::test]
async fn a_hosted_scan_without_paid_access_takes_a_free_fix_that_outranks_the_paid_one() {
    let server = MockServer::start().await;
    mount(&server, &listed_with(broader_free_fix()), false, true).await;
    let files = on_paid(&server.uri());

    let run = run_disk_with(
        &server,
        &files,
        false,
        &["--patch-server-url", &server.uri()],
    );

    assert_eq!(
        run.envelope["updates"][0]["oldUuid"], P_SRC,
        "{:#}",
        run.envelope
    );
    let lock = text(&run.changed, "Gemfile.lock");
    assert!(
        lock.contains(&index_url(&server.uri(), F_SRC)) && !lock.contains(P_SRC),
        "the lock names the registry of the free fix:\n{lock}"
    );
}

/// A project whose vendor ledger records the paid fix for nokogiri,
/// vendored as its two platform gems.
fn vendored_on_paid() -> BTreeMap<String, Vec<u8>> {
    let gemfile = "source \"https://rubygems.org\"\n\ngem \"nokogiri\", \"1.18.10\"\n";
    let lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.18.10-arm64-darwin)\n      racc (~> 1.4)\n    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n    racc (1.8.1)\n\nPLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\nDEPENDENCIES\n  nokogiri (= 1.18.10)\n\nBUNDLED WITH\n  4.0.15\n";
    let base = "pkg:gem/nokogiri@1.18.10";
    let state = json!({
        "version": 1,
        "entries": { base: {
            "ecosystem": "gem", "basePurl": base, "uuid": P_SRC,
            "artifact": { "path": format!(".socket/vendor/gem/{P_SRC}/nokogiri-1.18.10") },
            "wiring": [],
            "gemBuilds": [
                { "platform": "arm64-darwin", "uuid": P_DARWIN },
                { "platform": "x86_64-linux-gnu", "uuid": P_LINUX },
            ],
            "detached": true,
        } }
    });
    let mut files = BTreeMap::new();
    files.insert("Gemfile".to_string(), gemfile.as_bytes().to_vec());
    files.insert("Gemfile.lock".to_string(), lock.as_bytes().to_vec());
    files.insert(
        ".socket/vendor/state.json".to_string(),
        serde_json::to_vec_pretty(&state).unwrap(),
    );
    files
}

/// Vendored mode: the ledger records the paid fix. The plan of a scan
/// without paid access names no update and none of the free fix's patches.
#[tokio::test]
async fn a_vendored_scan_without_paid_access_keeps_a_platform_gem_on_its_paid_fix() {
    let server = MockServer::start().await;
    mount(&server, &listed_with(free_fix()), false, true).await;
    let files = vendored_on_paid();

    let run = run_disk_dry_mode(&server, &files, "vendored");

    assert!(run.changed.is_empty(), "{}", describe(&run.changed));
    assert_eq!(run.envelope["updates"], json!([]), "{:#}", run.envelope);
    assert_eq!(
        run.envelope["rollout"]["counts"]["upgrade"], 0,
        "{:#}",
        run.envelope
    );
    assert!(
        !names_the_free_fix(&run.envelope),
        "no event names the free fix: {:#}",
        run.envelope
    );
}

/// Whether an event of the run names a patch of the free fix.
fn names_the_free_fix(envelope: &Value) -> bool {
    let events = envelope["events"].as_array().into_iter().flatten();
    events
        .flat_map(|e| [F_SRC, F_DARWIN, F_LINUX].map(|free| e["uuid"] == free))
        .any(|named| named)
}

/// The in-memory engine settles the builds the same way: a lock on the
/// registry of the paid fix, on Socket's own patch host, is left as it is.
#[tokio::test]
async fn memory_keeps_a_platform_gem_on_its_paid_fix_without_paid_access() {
    let server = MockServer::start().await;
    mount(&server, &listed_with(free_fix()), false, true).await;
    let files = on_paid("https://patch.socket.dev");

    let mem = crate::memory(&server, &files, crate::options(None)).await;

    let changed: Vec<&str> = mem.changed_files.iter().map(|f| f.path.as_str()).collect();
    assert!(
        changed.is_empty(),
        "the lock still names the paid fix; changed {changed:?}"
    );
    assert_eq!(mem.rollout["counts"]["upgrade"], 0, "{:#}", mem.rollout);
}
