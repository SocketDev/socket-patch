//! Hermetic e2e for the gem hosted-mode stale-install guard
//! (`redirect_gem_stale_install`) — the live-verified warm-path defect where
//! `bundle install` never refetches an already-materialized gem after the
//! redirect, and neither do `--force`/`--redownload` (they reinstall from
//! the stale cached `.gem`). Full narrative + verified remedies: the "Gem
//! stale-install guard" section of CLI_CONTRACT.md.
//!
//! Coverage (real binary + wiremock; the "installed" gems are laid down by
//! hand in bundler's deployment layout, so no ruby/gem/bundler is needed):
//!
//!   0. REFRESH (the `refresh` tests at the end): a stale project-local
//!      install and a committed cache-dir archive are replaced with the
//!      sha256-verified patched gem, and by the upstream gem after a
//!      rollback; a shared gem home is left alone under one human warning;
//!      a dry run only says what it would do; an unverified or unreachable
//!      archive changes nothing. Arms 1-7 run where the patched archive
//!      cannot be fetched, so they pin the warning the refresh falls back
//!      to.
//!   1. STALE materialization → loud warning in the JSON envelope naming
//!      the installed dir, cache `.gem`, and specifications entry, plus the
//!      one-warning summary on stderr in human mode.
//!   2. ALREADY-PATCHED materialization → quiet (never false-positive).
//!   3. FRESH checkout (no materialization) → quiet.
//!   4. TWO gem homes both stale → one warning per home, each naming its
//!      own paths.
//!   5. RE-SCAN: a hosted scan fetches no patch record — the installed
//!      gem is judged by the archive RubyGems cached when installing it, so
//!      the warning re-fires on every re-scan while the committed wiring is
//!      left untouched.
//!   6. Same-run `--vex`: the stale purl is excluded from the attestation
//!      — the envelope must never attest a CVE its own warning says is
//!      live.
//!   7. Manifest-less standalone `vex` over the same committed state follows
//!      the installed tree: stale → nothing discoverable (no ledger, lock not
//!      yet converged); after the prescribed re-install (the lock bundler
//!      then writes — separate patch-registry `GEM` section on bundler >=
//!      2.2, the merged multi-remote section on <= 2.1) it attests from the
//!      lock + patch API; offline → `record_unavailable`; tampered →
//!      `hash_mismatch`; reverted pair → not attested (nothing wires it).

use std::path::{Path, PathBuf};

use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use wiremock::matchers::{body_string_contains, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "common/mod.rs"]
mod common;
#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;

const ORG: &str = "test-org";
const DEP: &str = "stale-probe-gem";
const DEP_VERSION: &str = "1.0.0";
const PURL: &str = "pkg:gem/stale-probe-gem@1.0.0";
const UUID: &str = "8a9b0c1d-2e3f-4a5b-8c6d-7e8f9a0b1c2d";
const TOKEN: &str = "66666666-6666-4666-8666-666666666666";
const GHSA: &str = "GHSA-gem-stale-e2e";

const UPSTREAM_LIB: &str =
    "module StaleProbeGem\n  def self.status\n    \"VULNERABLE\"\n  end\nend\n";
const PATCHED_LIB: &str = "module StaleProbeGem\n  def self.status\n    \"PATCHED\"\n  end\nend\n";
/// The `.gem` archives a real install leaves in the home's `cache/`: the
/// patched one is the artifact the grant names (its sha256 below).
const UPSTREAM_ARCHIVE: &[u8] = b"upstream-gem-archive-bytes";
const PATCHED_ARCHIVE: &[u8] = b"patched-gem-archive-bytes";

/// `path` as the CLI prints it in a suggested shell command: unquoted when
/// every character is safe, else single-quoted (mirrors `gem_refresh`'s
/// `shell_word`), so the expectations hold on Windows and in a temp dir
/// whose path has a space.
fn shell_word(path: &Path) -> String {
    let text = path.display().to_string();
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !text.is_empty() && text.chars().all(safe) {
        text
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

fn patched_archive_sha256() -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(PATCHED_ARCHIVE))
}

/// Mount the whole patches API: batch discovery, by-package selection, the
/// granted reference (rubygems-compact-index override, carrying the patched
/// archive's sha256), and — unless `view_budget` caps it — the patch view
/// whose file map carries the REAL before/after hashes of the fixture lib
/// (the standalone `vex` reads it). With `view_budget: Some(n)` the
/// view answers 200 exactly n times and 500 afterwards (the transient-fetch
/// re-fire arm).
async fn mount_api(server: &MockServer, view_budget: Option<u64>) {
    mount_api_for(server, view_budget, &patched_archive_sha256()).await;
}

/// [`mount_api`] with the grant naming `patched_sha` as the patched
/// archive's sha256.
async fn mount_api_for(server: &MockServer, view_budget: Option<u64>, patched_sha: &str) {
    mount_api_with(server, view_budget, patched_sha, &[]).await;
}

/// [`mount_api_for`] with the fix also patching the platform gems
/// `builds`, as `(platform, sha256 of the patched platform gem)`: each has
/// a patch of its own ([`platform_patch_uuid`]), built from the ruby gem's.
async fn mount_api_with(
    server: &MockServer,
    view_budget: Option<u64>,
    patched_sha: &str,
    builds: &[(&str, String)],
) {
    mount_patch_api_with(server, UUID, PATCHED_LIB, view_budget, patched_sha, builds).await;
}

/// [`mount_api_for`] for the patch `uuid`, whose patched lib is
/// `patched_lib`.
async fn mount_patch_api(
    server: &MockServer,
    uuid: &str,
    patched_lib: &str,
    view_budget: Option<u64>,
    patched_sha: &str,
) {
    mount_patch_api_with(server, uuid, patched_lib, view_budget, patched_sha, &[]).await;
}

/// The uuid of the patch of the platform gem `platform` that was built
/// from the patch `source`: each platform gem of a fix has a patch of its
/// own.
fn platform_patch_uuid(source: &str, platform: &str) -> String {
    let tail = platform
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    format!("{}{:012x}", &source[..24], tail & 0xffff_ffff_ffff)
}

/// The purl the patch of the platform gem `platform` is recorded under.
fn platform_purl(platform: &str) -> String {
    format!("{PURL}?platform={platform}")
}

/// [`mount_fix_api`] with every patch of the fix usable.
async fn mount_patch_api_with(
    server: &MockServer,
    uuid: &str,
    patched_lib: &str,
    view_budget: Option<u64>,
    patched_sha: &str,
    builds: &[(&str, String)],
) {
    mount_fix_api(
        server,
        uuid,
        patched_lib,
        view_budget,
        patched_sha,
        builds,
        &[],
    )
    .await;
}

/// The API of the fix whose source patch is `uuid` (the ruby gem's patch,
/// whose patched lib is `patched_lib`), with a patch of its own for each
/// platform gem in `builds`. Every patch's registry lists every gem of the
/// fix. `unusable`: `(platform, status)` of the platform patches whose
/// package reference answers that status (`pending_build`, `withdrawn`)
/// with nothing to install, and which the registries then do not list;
/// the platform `ruby` names the fix's source patch.
async fn mount_fix_api(
    server: &MockServer,
    uuid: &str,
    patched_lib: &str,
    view_budget: Option<u64>,
    patched_sha: &str,
    builds: &[(&str, String)],
    unusable: &[(&str, &str)],
) {
    mount_fix_api_as(
        server,
        PURL,
        uuid,
        patched_lib,
        view_budget,
        patched_sha,
        builds,
        unusable,
    )
    .await;
}

/// [`mount_fix_api`] with the source patch recorded under `source_purl`:
/// [`PURL`], or the `?platform=ruby` spelling the patch service records
/// the ruby gem's patch under.
#[allow(clippy::too_many_arguments)]
async fn mount_fix_api_as(
    server: &MockServer,
    source_purl: &str,
    uuid: &str,
    patched_lib: &str,
    view_budget: Option<u64>,
    patched_sha: &str,
    builds: &[(&str, String)],
    unusable: &[(&str, &str)],
) {
    // `(purl, uuid, platform, sha256)` of each patch, the source first.
    let mut patches: Vec<(String, String, Option<&str>, String)> = vec![(
        source_purl.to_string(),
        uuid.to_string(),
        None,
        patched_sha.to_string(),
    )];
    for (platform, sha) in builds {
        patches.push((
            platform_purl(platform),
            platform_patch_uuid(uuid, platform),
            Some(platform),
            sha.clone(),
        ));
    }
    let index_of = |uuid: &str| format!("{}/patch-registry/gem/{TOKEN}/{uuid}/", server.uri());
    let listed: Vec<serde_json::Value> = patches
        .iter()
        .map(|(purl, uuid, _, _)| {
            serde_json::json!({
                "uuid": uuid, "purl": purl, "tier": "free",
                "cveIds": [], "ghsaIds": [], "severity": "high",
                "title": "gem stale-install fixture"
            })
        })
        .collect();
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{ "purl": PURL, "patches": listed }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    let found: Vec<serde_json::Value> = patches
        .iter()
        .map(|(purl, uuid, _, _)| {
            serde_json::json!({
                "uuid": uuid, "purl": purl,
                "publishedAt": "2026-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free",
                "vulnerabilities": {}
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": found,
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    let mut results = serde_json::Map::new();
    let mut info = String::from("---\n");
    for (purl, patch_uuid, platform, sha) in &patches {
        let token = match platform {
            Some(platform) => format!("{DEP_VERSION}-{platform}"),
            None => DEP_VERSION.to_string(),
        };
        // `ruby` names the source patch, the ruby gem's.
        let status = unusable
            .iter()
            .find(|(unusable, _)| *unusable == platform.unwrap_or("ruby"))
            .map(|(_, status)| *status);
        if let Some(status) = status {
            results.insert(patch_uuid.clone(), serde_json::json!({ "status": status }));
            continue;
        }
        info.push_str(&format!("{token} |checksum:{sha}\n"));
        let hosted_url = format!(
            "{}/patch/gem/{DEP}/{DEP_VERSION}/{TOKEN}/{patch_uuid}/{DEP}-{token}.gem",
            server.uri()
        );
        results.insert(
            patch_uuid.clone(),
            serde_json::json!({
                "status": "granted",
                "url": hosted_url,
                "purl": purl,
                "rebuiltFromUuid": platform.map(|_| uuid),
                "artifacts": [{
                    "kind": "tarball",
                    "url": hosted_url,
                    "integrity": { "sha256": sha }
                }],
                "registryOverride": {
                    "kind": "rubygems-compact-index",
                    "indexUrl": index_of(patch_uuid),
                    "identifiers": {
                        "name": DEP,
                        "version": DEP_VERSION,
                        "gemChecksumSha256": sha,
                    },
                }
            }),
        );
    }
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let asked: serde_json::Map<String, serde_json::Value> = body["uuids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|uuid| uuid.as_str())
                .filter_map(|uuid| Some((uuid.to_string(), results.get(uuid)?.clone())))
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": asked }))
        })
        .mount(server)
        .await;
    // What each patch's registry lists: every gem of the fix.
    for (_, patch_uuid, _, _) in &patches {
        Mock::given(method("GET"))
            .and(path(format!(
                "/patch-registry/gem/{TOKEN}/{patch_uuid}/info/{DEP}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_string(info.clone()))
            .mount(server)
            .await;
    }
    // The view of a platform gem's patch: the same lib, under its purl.
    for (purl, patch_uuid, _, _) in patches.iter().skip(1) {
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/{ORG}/patches/view/{patch_uuid}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "uuid": patch_uuid,
                "purl": purl,
                "publishedAt": "2026-01-01T00:00:00Z",
                "files": {
                    "lib/stale_probe_gem.rb": {
                        "beforeHash": compute_git_sha256_from_bytes(UPSTREAM_LIB.as_bytes()),
                        "afterHash": compute_git_sha256_from_bytes(patched_lib.as_bytes()),
                    }
                },
                "vulnerabilities": {
                    GHSA: {
                        "cves": ["CVE-2026-4444"],
                        "summary": "gem stale-install fixture vuln",
                        "severity": "high",
                        "description": "d"
                    }
                },
                "description": "x", "license": "MIT", "tier": "free"
            })))
            .mount(server)
            .await;
    }
    let view = Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "uuid": uuid,
            "purl": source_purl,
            "publishedAt": "2026-01-01T00:00:00Z",
            "files": {
                "lib/stale_probe_gem.rb": {
                    "beforeHash": compute_git_sha256_from_bytes(UPSTREAM_LIB.as_bytes()),
                    "afterHash": compute_git_sha256_from_bytes(patched_lib.as_bytes()),
                }
            },
            "vulnerabilities": {
                GHSA: {
                    "cves": ["CVE-2026-4444"],
                    "summary": "gem stale-install fixture vuln",
                    "severity": "high",
                    "description": "d"
                }
            },
            "description": "x", "license": "MIT", "tier": "free"
        })));
    match view_budget {
        Some(n) => {
            if n > 0 {
                view.up_to_n_times(n).mount(server).await;
            }
            // After the budget: transient server failure — the re-fire arm.
            Mock::given(method("GET"))
                .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
                .respond_with(ResponseTemplate::new(500))
                .mount(server)
                .await;
        }
        None => view.mount(server).await,
    }
}

/// The committable pair: a plain Gemfile + a pre-CHECKSUMS Gemfile.lock (the
/// bundler 1/2 lock shape — the guard must not depend on the CHECKSUMS-era
/// grammar).
fn write_manifest_pair(proj: &Path) {
    std::fs::write(
        proj.join("Gemfile"),
        format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n"),
    )
    .unwrap();
    std::fs::write(
        proj.join("Gemfile.lock"),
        format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    {DEP} ({DEP_VERSION})\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  {DEP} (= {DEP_VERSION})\n\n\
             BUNDLED WITH\n   1.17.3\n"
        ),
    )
    .unwrap();
}

/// Materialize the gem in bundler's deployment layout under one ruby-version
/// home — installed dir + cached `.gem` + specifications entry, exactly what
/// a real `bundle install` leaves (the cached archive is the patched one
/// exactly when the lib is). Paths are built COMPONENT-WISE (the same
/// join operations the crawler uses) so their `display()` matches the
/// production warning text byte-for-byte on every platform.
/// Returns (installed gem dir, cache .gem path, specifications path).
fn materialize_installed_gem(
    proj: &Path,
    ruby_version: &str,
    lib_content: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let home = proj
        .join("vendor")
        .join("bundle")
        .join("ruby")
        .join(ruby_version);
    let gem_dir = home.join("gems").join(format!("{DEP}-{DEP_VERSION}"));
    std::fs::create_dir_all(gem_dir.join("lib")).unwrap();
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), lib_content).unwrap();
    let cache = home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"));
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    let archive = if lib_content == PATCHED_LIB {
        PATCHED_ARCHIVE
    } else {
        UPSTREAM_ARCHIVE
    };
    std::fs::write(&cache, archive).unwrap();
    let spec = home
        .join("specifications")
        .join(format!("{DEP}-{DEP_VERSION}.gemspec"));
    std::fs::create_dir_all(spec.parent().unwrap()).unwrap();
    std::fs::write(&spec, "# stub gemspec\n").unwrap();
    (gem_dir, cache, spec)
}

/// The archive RubyGems leaves in `home/cache/` for the gem it installed.
fn cache_archive(home: &Path, archive: &[u8]) {
    let cache = home.join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join(format!("{DEP}-{DEP_VERSION}.gem")), archive).unwrap();
}

fn hosted_scan_json(proj: &Path, api: &str) -> (i32, String, String) {
    common::run_with_env(
        proj,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().expect("utf8 tmp path"),
            "--api-url",
            api,
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &[],
    )
}

/// How many hosted pins the run wrote (v5.0: the `applied` / `verified`
/// events with `details.mode: "hosted"`, formerly `redirect.redirected`).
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

fn stale_warnings(env: &serde_json::Value) -> Vec<String> {
    env["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["code"] == "redirect_gem_stale_install")
        .map(|w| w["detail"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// STALE materialization the refresh cannot fix (the patch registry does
/// not serve the archive): the redirect succeeds, nothing of the install is
/// changed, AND the envelope carries the machine-readable warning naming
/// the stale install, why it was not refreshed, and the verified remedy.
/// The human path prints one summary warning with the same facts.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_redirect_over_stale_install_warns_loudly() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (gem_dir, cache, spec) = materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);

    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(
        code, 0,
        "hosted scan must succeed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    let gemfile = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
    assert!(
        gemfile.contains("/patch-registry/gem/"),
        "Gemfile must gain the patch-registry source:\n{gemfile}"
    );

    let details = stale_warnings(&env);
    assert_eq!(
        details.len(),
        1,
        "exactly one stale-install warning for the one stale materialization: {env}"
    );
    let detail = &details[0];
    // The detail must name the dep, every stale path, and the VERIFIED remedy.
    assert!(detail.contains(PURL), "detail must name the purl: {detail}");
    for p in [&gem_dir, &cache, &spec] {
        assert!(
            detail.contains(&p.display().to_string()),
            "detail must name the stale path {}: {detail}",
            p.display()
        );
    }
    assert!(
        detail.contains("`bundle install`"),
        "detail must prescribe the re-install: {detail}"
    );
    assert!(
        detail.contains("was not refreshed (the patched gem could not be downloaded"),
        "detail must say why the refresh did not happen: {detail}"
    );

    // The installed tree was NOT touched: without the verified patched
    // archive in hand nothing is changed, and nothing is ever deleted.
    assert_eq!(
        std::fs::read_to_string(gem_dir.join("lib").join("stale_probe_gem.rb")).unwrap(),
        UPSTREAM_LIB,
        "detection must never modify the installed tree"
    );
    assert!(
        cache.is_file() && spec.is_file(),
        "detection must not delete"
    );

    // Human-mode re-scan (idempotent) re-detects and mirrors the SAME detail
    // to stderr — a re-run keeps warning until the stale install is gone.
    let (code, _stdout, stderr) = common::run_with_env(
        &proj,
        &[
            "scan",
            "--mode",
            "hosted",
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
        &[],
    );
    assert_eq!(code, 0, "human re-scan must succeed:\n{stderr}");
    assert!(
        stderr.contains(
            "Warning: 1 gem is still unpatched on disk after the switch to hosted patches."
        ),
        "human mode must print the stale-install summary on stderr:\n{stderr}"
    );
    assert_eq!(
        stderr.matches("still unpatched on disk").count(),
        1,
        "one stale-install warning for the run:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("stale-probe-gem {DEP_VERSION}"))
            && stderr.contains(&spec.display().to_string())
            && stderr.contains(&cache.display().to_string()),
        "human mode must name the gem and the files to remove:\n{stderr}"
    );
}

/// ALREADY-PATCHED materialization (every record file at afterHash): the
/// warning must NOT fire — the check may never false-positive on a patched
/// install (e.g. agent-mode apply preceded the mode switch).
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_redirect_over_patched_install_stays_quiet() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    materialize_installed_gem(&proj, "3.3.0", PATCHED_LIB);

    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(
        code, 0,
        "hosted scan must succeed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    assert!(
        stale_warnings(&env).is_empty(),
        "an already-patched materialization must never trip the stale warning: {env}"
    );
    assert_eq!(
        view_requests(&server).await,
        0,
        "the cached archive judges the install: no patch view is fetched"
    );
}

async fn view_requests(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path().contains("/patches/view/"))
        .count()
}

/// A gem home whose `cache/` was pruned after install (`rm -rf
/// $BUNDLE_PATH/cache` in an image, `gem cleanup`) has no archive to judge
/// the installed copy by: the scan fetches that patch's view record and
/// judges the copy from it.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_pruned_cache_is_judged_by_the_patch_view() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (_, cache, _) = materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);
    std::fs::remove_file(&cache).unwrap();

    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    assert_eq!(
        stale_warnings(&env).len(),
        1,
        "judged stale by the view: {env}"
    );
    assert_eq!(view_requests(&server).await, 1, "one view, for that purl");
}

/// Pruned cache and a failing view fetch: nothing can judge the installed
/// copy, so the same run's `--vex` withholds the purl instead of assuming
/// it patched.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_unjudgeable_install_is_not_vex_attested() {
    let server = MockServer::start().await;
    mount_api(&server, Some(0)).await; // every view fetch fails
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (_, cache, _) = materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);
    std::fs::remove_file(&cache).unwrap();

    let vex_path = proj.join("out.vex.json");
    let (code, stdout, stderr) = common::run_with_env(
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
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    assert!(
        stale_warnings(&env).is_empty(),
        "no evidence, no warning: {env}"
    );
    if let Ok(doc) = std::fs::read_to_string(&vex_path) {
        assert!(
            !doc.contains(PURL),
            "an unjudged purl is never attested:\n{doc}"
        );
    }
    assert_ne!(
        code, 0,
        "nothing attestable fails the --vex run.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        view_requests(&server).await >= 1,
        "the probe asked for the view"
    );
}

/// FRESH CHECKOUT (no materialization): quiet — the redirect's normal
/// `bundle install` flow fetches the patched gem; there is nothing stale.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_redirect_fresh_checkout_stays_quiet() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    // No vendor/bundle at all — the lockfile supplement carries discovery.

    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(
        code, 0,
        "hosted scan must succeed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    assert!(
        stale_warnings(&env).is_empty(),
        "a fresh checkout must not trip the stale warning: {env}"
    );
}

/// What agent mode left in `proj`: one manifest record per `(purl, uuid)`.
fn write_agent_records(proj: &Path, records: &[(&str, &str)]) -> std::path::PathBuf {
    let dir = proj.join(".socket");
    std::fs::create_dir_all(&dir).unwrap();
    let mut patches = serde_json::Map::new();
    for (purl, uuid) in records {
        patches.insert(
            (*purl).to_string(),
            serde_json::json!({
                "uuid": uuid,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": { "lib/stale_probe_gem.rb": {
                    "beforeHash": "a".repeat(64),
                    "afterHash": "b".repeat(64),
                } },
                "vulnerabilities": {},
                "description": "agent-mode fixture",
                "license": "MIT",
                "tier": "free",
            }),
        );
    }
    let path = dir.join("manifest.json");
    let manifest = serde_json::json!({ "patches": patches });
    std::fs::write(&path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    path
}

/// A project that agent mode patched and that then moves to hosted mode.
/// The patch service publishes a pure-Ruby gem's patch under
/// `?platform=ruby`, which is how agent mode recorded it, while the hosted
/// run confirms the gem by its unqualified purl. The record of a patch the
/// pin replaced goes all the same: it is the release's own record. The
/// record of a platform build the lock does not list stays, since its
/// patch is its own and the pin says nothing about it. The mock server is
/// named as the patch server so the lockfile walk attests the pin.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_scan_removes_the_ruby_platform_record_of_a_replaced_patch() {
    const REPLACED: &str = "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a";
    let ruby_record = format!("{PURL}?platform=ruby");
    let java_record = format!("{PURL}?platform=java");
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let manifest =
        write_agent_records(&proj, &[(&ruby_record, REPLACED), (&java_record, REPLACED)]);

    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().expect("utf8 tmp path"),
            "--api-url",
            &server.uri(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            &server.uri(),
        ],
        &[],
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();
    let kept: Vec<&String> = after["patches"].as_object().unwrap().keys().collect();
    assert_eq!(kept, [&java_record], "envelope: {env}");
}

/// #2792: the patch service records the ruby gem's patch as
/// `pkg:gem/<name>@<version>?platform=ruby`, and a hosted scan reports the
/// gem under that purl. `rollback` and `remove` take the purl the scan
/// printed, as they do in agent and vendored mode, and hand the pre-scan
/// pair back byte for byte. So does the versionless spelling of it. A purl
/// of another release still selects nothing and changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_unwind_takes_the_qualified_purl_the_scan_reports() {
    let qualified = format!("{PURL}?platform=ruby");
    let versionless = format!("pkg:gem/{DEP}?platform=ruby");
    let other_release = format!("pkg:gem/{DEP}@9.9.9?platform=ruby");
    for (command, json, by_version) in [
        ("rollback", false, true),
        ("rollback", true, true),
        ("remove", false, true),
        ("remove", true, true),
        ("rollback", false, false),
        ("remove", false, false),
    ] {
        let case = format!("{command} json={json} by_version={by_version}");
        let server = MockServer::start().await;
        mount_fix_api_as(
            &server,
            &qualified,
            UUID,
            PATCHED_LIB,
            None,
            &patched_archive_sha256(),
            &[],
            &[],
        )
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let pair = |proj: &Path| {
            ["Gemfile", "Gemfile.lock"]
                .map(|name| std::fs::read_to_string(proj.join(name)).unwrap())
        };
        let before = pair(&proj);

        let uri = server.uri();
        let (code, stdout, stderr) = hosted_scan_json(&proj, &uri);
        assert_eq!(code, 0, "{case}:\n{stdout}\n{stderr}");
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(hosted_pinned(&env), 1, "{case}: {env}");
        // The purl the scan itself reports for the pin.
        let reported: Vec<&str> = env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|event| event["details"]["mode"] == "hosted")
            .filter_map(|event| event["purl"].as_str())
            .collect();
        assert_eq!(reported, [qualified.as_str()], "{case}: {env}");
        let pinned = pair(&proj);
        assert!(pinned[1].contains("/patch-registry/"), "{case}: premise");

        let unwind = |purl: &str| {
            let mut args = vec![
                command,
                purl,
                "--yes",
                "--cwd",
                proj.to_str().unwrap(),
                "--api-url",
                uri.as_str(),
                "--org",
                ORG,
                "--api-token",
                "fake",
                "--patch-server-url",
                uri.as_str(),
            ];
            if json {
                args.push("--json");
            }
            common::run_with_env(&proj, &args, &[])
        };

        let (code, stdout, stderr) = unwind(&other_release);
        assert_eq!(code, 1, "{case}:\n{stdout}\n{stderr}");
        assert_eq!(
            pair(&proj),
            pinned,
            "{case}: another release is not this pin"
        );

        let target = if by_version {
            reported[0]
        } else {
            versionless.as_str()
        };
        let (code, stdout, stderr) = unwind(target);
        assert_eq!(code, 0, "{case}:\n{stdout}\n{stderr}");
        assert_eq!(pair(&proj), before, "{case}: the pair is back as it was");
    }
}

/// #2303: a hosted pin is the `source:` option on the Gemfile declaration
/// and the gem's own `GEM` section in the lock. When the Gemfile loses the
/// option while the lock keeps the section (a merge that took the other
/// side of the Gemfile, a `git checkout` of that one file), Bundler takes
/// the gem from the default source again: a frozen install fails and an
/// ordinary one installs the upstream gem. The re-scan must report the gem
/// as skipped, not as patched, say what happened and how to get the patch
/// back, write nothing, and its `--vex` must not attest the gem.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_rescan_over_a_gemfile_that_lost_its_source_is_not_reported_patched() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let gemfile = format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n");
    std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
    std::fs::write(
        proj.join("Gemfile.lock"),
        format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    {DEP} ({DEP_VERSION})\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  {DEP} (= {DEP_VERSION})\n\n\
             BUNDLED WITH\n   2.6.9\n"
        ),
    )
    .unwrap();
    // No gems installed: a fresh checkout, as CI has before `bundle install`.

    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    let pinned_gemfile = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
    let pinned_lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    assert!(pinned_gemfile.contains("source: \""), "{pinned_gemfile}");
    assert!(pinned_lock.contains(&format!("{DEP} (= {DEP_VERSION})!")));

    // The pair intact: the re-scan still counts the pin, and its `--vex`
    // attests it.
    let vex_path = proj.join("out.vex.json");
    let vex_scan = || {
        let _ = std::fs::remove_file(&vex_path);
        let (code, stdout, stderr) = common::run_with_env(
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
                "--vex",
                vex_path.to_str().unwrap(),
                "--vex-product",
                "pkg:gem/app@1.0.0",
            ],
            &[],
        );
        let env = common::parse_json_envelope(&stdout);
        (code, env, stderr, std::fs::read_to_string(&vex_path).ok())
    };
    let (code, env, stderr, doc) = vex_scan();
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    assert!(doc.is_some_and(|doc| doc.contains(PURL)), "{env}");

    // The Gemfile goes back to what it was; the lock keeps the section.
    std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
    let (code, env, stderr, doc) = vex_scan();
    assert_eq!(
        hosted_pinned(&env),
        0,
        "nothing installs the patch, so it is not a pin: {env}\nstderr:\n{stderr}"
    );
    let skipped: Vec<&serde_json::Value> = env["events"]
        .as_array()
        .expect("events")
        .iter()
        .filter(|e| e["action"] == "skipped" && e["errorCode"] == "redirect_unconfirmed")
        .collect();
    assert_eq!(skipped.len(), 1, "envelope: {env}");
    assert_eq!(skipped[0]["purl"], PURL, "envelope: {env}");
    let warning: Vec<&str> = env["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .filter(|w| w["code"] == "redirect_gem_source_option")
        .filter_map(|w| w["detail"].as_str())
        .collect();
    let [detail] = warning.as_slice() else {
        panic!("one refusal for the gem: {env}");
    };
    assert!(
        detail.contains("still resolves")
            && detail.contains("is NOT patched")
            && detail.contains("run `bundle install` once without frozen mode"),
        "the refusal says what happened and the way back: {detail}"
    );
    assert!(
        !detail.contains(TOKEN),
        "no grant token in the text: {detail}"
    );
    assert!(
        !doc.is_some_and(|doc| doc.contains(PURL)),
        "a gem no install takes from the patch source is never attested: {env}"
    );
    // Nothing to attest fails the `--vex` run, as for any other gem the
    // run could not pin.
    assert_ne!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        gemfile,
        "the Gemfile must stay byte-identical"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        pinned_lock,
        "the lock must stay byte-identical"
    );
}

/// #1055: the installed copy is a version the project's lock doesn't
/// resolve (another project put it in the gem home; here the lock resolves
/// 2.0.0 under `~> 2.0` while only 1.0.0 is installed). Hosted mode must
/// skip it with `redirect_gem_version_not_locked` and leave the Gemfile and
/// lock byte-identical, never rewrite the declaration to the older version.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_scan_never_pins_a_version_the_lock_does_not_resolve() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let gemfile = format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"~> 2.0\"\n");
    let lock = format!(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    {DEP} (2.0.0)\n\n\
         PLATFORMS\n  ruby\n\nDEPENDENCIES\n  {DEP} (~> 2.0)\n\n\
         BUNDLED WITH\n   2.6.9\n"
    );
    std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
    std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();
    materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);

    let (_code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(
        hosted_pinned(&env),
        0,
        "nothing may be redirected: {env}\nstderr:\n{stderr}"
    );
    let codes: Vec<&str> = env["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|w| w["code"].as_str())
        .collect();
    assert!(
        codes.contains(&"redirect_gem_version_not_locked"),
        "the unlocked version must be reported: {env}"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        gemfile,
        "the user's `~> 2.0` constraint must survive"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        lock,
        "the lock must stay byte-identical"
    );
}

/// #1125: the same shared-home copy, but the project has no lock at all
/// (a fresh library clone before `bundle install`). Nothing says which
/// version the project resolves, so hosted mode must neither rewrite the
/// user's `~> 2.0` down to the installed 1.0.0 nor append the gem to a
/// Gemfile that never declared it: it skips with `redirect_gem_no_lockfile`
/// (whose detail names `bundle lock`) and writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_scan_without_a_lock_pins_nothing() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    for gemfile in [
        format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"~> 2.0\"\n"),
        "source \"https://rubygems.org\"\ngem \"tiny-dep\"\n".to_string(),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
        materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);

        let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
        assert!(
            common::envelope::hosted_pins(&env).is_empty(),
            "nothing may be redirected: {env}\nstderr:\n{stderr}"
        );
        let hit: Vec<&serde_json::Value> = env["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .filter(|w| w["code"] == "redirect_gem_no_lockfile")
            .collect();
        assert_eq!(hit.len(), 1, "the missing lock must be reported: {env}");
        assert!(
            hit[0]["detail"].as_str().unwrap().contains("bundle lock"),
            "the remedy names `bundle lock`: {env}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            gemfile,
            "the Gemfile must stay byte-identical"
        );
        assert!(!proj.join("Gemfile.lock").exists());
    }
}

/// TWO gem homes (two ruby versions under vendor/bundle) both stale: one
/// warning per home, each naming its own home's paths — multiplicity is
/// per materialization, not per purl.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_redirect_warns_once_per_stale_gem_home() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (dir_a, cache_a, _) = materialize_installed_gem(&proj, "3.2.0", UPSTREAM_LIB);
    let (dir_b, cache_b, _) = materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);

    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let env = common::parse_json_envelope(&stdout);
    let details = stale_warnings(&env);
    assert_eq!(details.len(), 2, "one warning per stale gem home: {env}");
    let a = details
        .iter()
        .find(|d| d.contains(&dir_a.display().to_string()))
        .unwrap_or_else(|| panic!("no warning names {}: {details:?}", dir_a.display()));
    assert!(a.contains(&cache_a.display().to_string()), "{a}");
    let b = details
        .iter()
        .find(|d| d.contains(&dir_b.display().to_string()))
        .unwrap_or_else(|| panic!("no warning names {}: {details:?}", dir_b.display()));
    assert!(b.contains(&cache_b.display().to_string()), "{b}");
}

/// v5 hosted mode keeps no ledger and fetches no record: scan 1 warns
/// (from the installed gem's cached archive) and persists nothing but the
/// Gemfile/lock edits; scan 2 asks for no patch view either, warns again,
/// exits 0, and leaves the committed wiring byte-identical (the re-run is
/// idempotent) — still with no ledger.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_rescan_rewarns_without_fetching_records_and_keeps_the_wiring() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (gem_dir, ..) = materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);

    let (code, stdout, _) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(code, 0);
    let env = common::parse_json_envelope(&stdout);
    let details = stale_warnings(&env);
    assert_eq!(details.len(), 1, "scan 1 must warn: {env}");
    assert!(details[0].contains(&gem_dir.display().to_string()), "{env}");
    let ledger = proj.join(".socket/vendor/redirect-state.json");
    assert!(!ledger.exists(), "hosted mode writes no redirect ledger");
    let gemfile = std::fs::read(proj.join("Gemfile")).unwrap();
    let lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();

    let (code, stdout, _) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(code, 0, "{stdout}");
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(stale_warnings(&env).len(), 1, "scan 2 warns again: {env}");
    assert!(!stdout.contains("record_fetch_failed"), "{env}");
    let views = server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path().contains("/patches/view/"))
        .count();
    assert_eq!(views, 0, "a hosted scan never fetches a patch view");
    assert_eq!(
        std::fs::read(proj.join("Gemfile")).unwrap(),
        gemfile,
        "the re-run leaves the Gemfile as the first run wrote it"
    );
    assert_eq!(
        std::fs::read(proj.join("Gemfile.lock")).unwrap(),
        lock,
        "the re-run leaves the lock as the first run wrote it"
    );
    assert!(!ledger.exists(), "still no ledger");
}

/// Same-run `--vex` consistency: a stale-flagged purl is EXCLUDED from the
/// run's `assume_applied` attestation — the envelope must never
/// attest a CVE its own warning says is live. With the only patch stale,
/// verification finds nothing attestable, so the run fails the VEX step
/// (the embedded-VEX fail-the-command contract) and no document attests
/// the purl.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_stale_purl_is_not_vex_attested_in_the_same_run() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);

    let vex_path = proj.join("out.vex.json");
    let (code, stdout, stderr) = common::run_with_env(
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
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    // The warning fired…
    assert_eq!(
        stale_warnings(&env).len(),
        1,
        "the stale warning must be in the same envelope: {env}"
    );
    // …so the purl must NOT be attested by any written document.
    if let Ok(doc) = std::fs::read_to_string(&vex_path) {
        assert!(
            !doc.contains(PURL),
            "a stale purl must never be attested by the same run's VEX:\n{doc}"
        );
    }
    // With the only patch stale-excluded there is nothing to attest — the
    // embedded-VEX contract fails the command rather than writing an
    // evidence-free document.
    assert_ne!(
        code, 0,
        "an all-stale --vex run must fail, not attest.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(env["status"], "error", "envelope: {env}");
}

/// #796: Bundler 4's `bundle install --standalone` installs into
/// `<proj>/bundle/ruby/<abi>/` and writes `bundle/bundler/setup.rb`, but no
/// `.bundle/config` (bundler 4 no longer remembers CLI flags). That tree is
/// what the app loads, so a stale UNPATCHED copy there must trip the guard
/// with the project-local remedy, and the same run's `--vex` must not
/// attest the purl.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_stale_bundler4_standalone_install_warns_and_is_not_attested() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = proj.join("bundle").join("ruby").join("3.3.0");
    let gem_dir = home.join("gems").join(format!("{DEP}-{DEP_VERSION}"));
    std::fs::create_dir_all(gem_dir.join("lib")).unwrap();
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), UPSTREAM_LIB).unwrap();
    cache_archive(&home, UPSTREAM_ARCHIVE);
    std::fs::create_dir_all(proj.join("bundle").join("bundler")).unwrap();
    std::fs::write(
        proj.join("bundle").join("bundler").join("setup.rb"),
        "require 'rbconfig'\n",
    )
    .unwrap();
    assert!(!proj.join(".bundle").exists(), "bundler 4 writes no config");

    let vex_path = proj.join("out.vex.json");
    let (code, stdout, stderr) = common::run_with_env(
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
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(hosted_pinned(&env), 1, "envelope: {env}");
    let details = stale_warnings(&env);
    assert_eq!(
        details.len(),
        1,
        "the stale standalone copy must trip the guard: {env}\nstderr:\n{stderr}"
    );
    assert!(
        details[0].contains(&gem_dir.display().to_string())
            && !details[0].contains("shared gem home"),
        "the warning must name the standalone copy as project-local: {}",
        details[0]
    );
    if let Ok(doc) = std::fs::read_to_string(&vex_path) {
        assert!(
            !doc.contains(PURL),
            "a stale standalone copy must never be attested:\n{doc}"
        );
    }
    assert_ne!(
        code, 0,
        "an all-stale --vex run must fail, not attest.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// #967: with `simulate_version 5` (Bundler 4.x) or
/// `default_install_uses_path` (2.x) and no path in any tier, Bundler
/// installs into `<root>/.bundle/<engine>/<abi>/gems`. A stale copy there is
/// what `bundle exec` loads, so the guard must name it and the same run's
/// `--vex` must not attest the purl.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_stale_dot_bundle_install_warns_and_is_not_attested() {
    for config in [
        "---\nBUNDLE_SIMULATE_VERSION: \"5\"\n",
        "---\nBUNDLE_DEFAULT_INSTALL_USES_PATH: \"true\"\n",
    ] {
        let server = MockServer::start().await;
        mount_api(&server, None).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let home = proj.join(".bundle").join("ruby").join("3.3.0");
        let gem_dir = home.join("gems").join(format!("{DEP}-{DEP_VERSION}"));
        std::fs::create_dir_all(gem_dir.join("lib")).unwrap();
        std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), UPSTREAM_LIB).unwrap();
        cache_archive(&home, UPSTREAM_ARCHIVE);
        std::fs::write(proj.join(".bundle").join("config"), config).unwrap();

        let vex_path = proj.join("out.vex.json");
        let (code, stdout, stderr) = common::run_with_env(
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
                "--vex",
                vex_path.to_str().unwrap(),
                "--vex-product",
                "pkg:gem/app@1.0.0",
            ],
            &[],
        );
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(hosted_pinned(&env), 1, "{config}: envelope: {env}");
        let details = stale_warnings(&env);
        assert_eq!(
            details.len(),
            1,
            "{config}: the stale .bundle copy must trip the guard: {env}\nstderr:\n{stderr}"
        );
        assert!(
            details[0].contains(&gem_dir.display().to_string())
                && !details[0].contains("shared gem home"),
            "{config}: the warning must name the .bundle copy as project-local: {}",
            details[0]
        );
        if let Ok(doc) = std::fs::read_to_string(&vex_path) {
            assert!(
                !doc.contains(PURL),
                "{config}: a stale .bundle copy must never be attested:\n{doc}"
            );
        }
        assert_ne!(
            code, 0,
            "{config}: an all-stale --vex run must fail, not attest.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

/// #483: bundler's cache dir is the `cache_path` setting — `bundle config
/// set --local cache_path vendor/gems` (a committed `.bundle/config`) or a
/// `BUNDLE_CACHE_PATH` export. A fresh checkout whose committed archive at
/// that path is the UNPATCHED upstream `.gem` installs those bytes, so the
/// standalone cache warning must name it and the same run's `--vex` must
/// not attest the purl — exactly as for the default `vendor/cache`. Under
/// `BUNDLE_IGNORE_CONFIG` the committed setting is ignored, by bundler and
/// by the guard alike, so the default `vendor/cache` archive still counts.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_stale_archive_at_configured_cache_path_warns_and_is_not_attested() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let moved = "---\nBUNDLE_CACHE_PATH: \"vendor/gems\"\n";
    // #951: Bundler drops a trailing `# comment` from the value.
    let commented = "---\nBUNDLE_CACHE_PATH: vendor/gems # committed gem cache\n";
    for (label, config, env, cache_dir) in [
        ("app-config", Some(moved), &[][..], "gems"),
        ("app-config-commented", Some(commented), &[][..], "gems"),
        (
            "env",
            None,
            &[("BUNDLE_CACHE_PATH", "vendor/gems")][..],
            "gems",
        ),
        // BUNDLE_IGNORE_CONFIG: bundler skips the file, so the ignored
        // `cache_path` moves nothing and `vendor/cache` is still installed.
        (
            "ignore-config",
            Some(moved),
            &[("BUNDLE_IGNORE_CONFIG", "1")][..],
            "cache",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        if let Some(config) = config {
            std::fs::create_dir_all(proj.join(".bundle")).unwrap();
            std::fs::write(proj.join(".bundle").join("config"), config).unwrap();
        }
        let archive = proj
            .join("vendor")
            .join(cache_dir)
            .join(format!("{DEP}-{DEP_VERSION}.gem"));
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        std::fs::write(&archive, UPSTREAM_ARCHIVE).unwrap();

        let vex_path = proj.join("out.vex.json");
        let (code, stdout, stderr) = common::run_with_env(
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
                "--vex",
                vex_path.to_str().unwrap(),
                "--vex-product",
                "pkg:gem/app@1.0.0",
            ],
            env,
        );
        let env = common::parse_json_envelope(&stdout);
        let warnings = stale_warnings(&env);
        assert_eq!(
            warnings.len(),
            1,
            "{label}: the configured cache archive must warn: {env}\nstderr:\n{stderr}"
        );
        assert!(
            warnings[0].contains(&archive.display().to_string()),
            "{label}: the warning must name the configured archive: {}",
            warnings[0]
        );
        if let Ok(doc) = std::fs::read_to_string(&vex_path) {
            assert!(
                !doc.contains(PURL),
                "{label}: a stale purl must never be attested by the same run's VEX:\n{doc}"
            );
        }
        assert_ne!(
            code, 0,
            "{label}: an all-stale --vex run must fail, not attest.\nstdout:\n{stdout}"
        );
    }
}

/// #577: Bundler reads settings local → env → GLOBAL → default, and the
/// global tier is the file `bundle config set --global …` writes:
/// `$BUNDLE_CONFIG`, else `$BUNDLE_USER_CONFIG`, else
/// `$BUNDLE_USER_HOME/config`, else `~/.bundle/config`. A global
/// `cache_path` moves bundler's install-from cache exactly like a local
/// one, so the stale archive there must warn and must not be attested.
/// A local `cache_path` still beats the global one, and under
/// `BUNDLE_IGNORE_CONFIG` neither file counts.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_stale_archive_at_global_cache_path_warns_and_is_not_attested() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let moved = "---\nBUNDLE_CACHE_PATH: \"vendor/gems\"\n";
    // (label, env var naming the global file or its dir, local config,
    // extra env, cache dir the archive sits in)
    for (label, global_var, local, extra, cache_dir) in [
        ("home", "HOME", None, None, "gems"),
        ("user-config", "BUNDLE_USER_CONFIG", None, None, "gems"),
        ("user-home", "BUNDLE_USER_HOME", None, None, "gems"),
        ("bundle-config", "BUNDLE_CONFIG", None, None, "gems"),
        // The local tier beats the global one: the global `vendor/gems`
        // is shadowed by the local `vendor/other`.
        (
            "local-wins",
            "HOME",
            Some("---\nBUNDLE_CACHE_PATH: \"vendor/other\"\n"),
            None,
            "other",
        ),
        // Bundler skips every config file: `vendor/cache` stays in force.
        (
            "ignore-config",
            "HOME",
            None,
            Some(("BUNDLE_IGNORE_CONFIG", "1")),
            "cache",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        if let Some(local) = local {
            std::fs::create_dir_all(proj.join(".bundle")).unwrap();
            std::fs::write(proj.join(".bundle").join("config"), local).unwrap();
        }
        // Lay the global config down where `global_var` points bundler.
        let user = tmp.path().join("user");
        let (global_value, global_file) = match global_var {
            "HOME" => (user.clone(), user.join(".bundle").join("config")),
            "BUNDLE_USER_HOME" => (user.clone(), user.join("config")),
            _ => (user.join("bundle-config"), user.join("bundle-config")),
        };
        std::fs::create_dir_all(global_file.parent().unwrap()).unwrap();
        std::fs::write(&global_file, moved).unwrap();
        let archive = proj
            .join("vendor")
            .join(cache_dir)
            .join(format!("{DEP}-{DEP_VERSION}.gem"));
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        std::fs::write(&archive, UPSTREAM_ARCHIVE).unwrap();

        let global_value = global_value.to_str().unwrap().to_string();
        let mut env: Vec<(&str, &str)> = vec![(global_var, &global_value)];
        // HOME keeps pointing somewhere empty for the non-HOME rows, so an
        // ambient ~/.bundle/config cannot leak in.
        let empty_home = tmp.path().join("empty-home");
        let empty_home = empty_home.to_str().unwrap().to_string();
        if global_var != "HOME" {
            env.push(("HOME", &empty_home));
        }
        env.extend(extra);

        let vex_path = proj.join("out.vex.json");
        let (code, stdout, stderr) = common::run_with_env(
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
                "--vex",
                vex_path.to_str().unwrap(),
                "--vex-product",
                "pkg:gem/app@1.0.0",
            ],
            &env,
        );
        let envelope = common::parse_json_envelope(&stdout);
        let warnings = stale_warnings(&envelope);
        assert_eq!(
            warnings.len(),
            1,
            "{label}: the globally configured cache archive must warn: {envelope}\nstderr:\n{stderr}"
        );
        assert!(
            warnings[0].contains(&archive.display().to_string()),
            "{label}: the warning must name the archive bundler installs from: {}",
            warnings[0]
        );
        if let Ok(doc) = std::fs::read_to_string(&vex_path) {
            assert!(
                !doc.contains(PURL),
                "{label}: a stale purl must never be attested by the same run's VEX:\n{doc}"
            );
        }
        assert_ne!(
            code, 0,
            "{label}: an all-stale --vex run must fail, not attest.\nstdout:\n{stdout}"
        );
    }
}

/// #577: a global `gemfile` setting (`bundle config set --global gemfile
/// Gemfile.next`) makes bundler load `Gemfile.next`, exactly like the local
/// one #507 covers. The hosted scan must refuse with
/// `redirect_gem_bundle_gemfile_unsupported`, leave the `Gemfile` pair
/// untouched, and attest nothing.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_global_gemfile_setting_is_refused() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    // The refused lock contributes no packages, so the scan only reaches
    // the redirect (and its refusal) through an installed copy of the gem.
    // Lay one down in the project rather than leaning on whatever `gem env`
    // reports for the host: on Windows that probe can outlive its 10s
    // budget, the scan then finds nothing, and the refusal never runs.
    materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);
    std::fs::write(
        proj.join("Gemfile.next"),
        format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n"),
    )
    .unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(home.join(".bundle")).unwrap();
    std::fs::write(
        home.join(".bundle").join("config"),
        "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n",
    )
    .unwrap();
    let pristine_gemfile = std::fs::read(proj.join("Gemfile")).unwrap();
    let pristine_lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();

    let vex_path = proj.join("out.vex.json");
    let (code, stdout, stderr) = common::run_with_env(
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
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
        &[("HOME", home.to_str().unwrap())],
    );
    let envelope = common::parse_json_envelope(&stdout);
    let warnings: Vec<&serde_json::Value> = envelope["warnings"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let refusal = warnings
        .iter()
        .find(|w| w["code"] == "redirect_gem_bundle_gemfile_unsupported")
        .unwrap_or_else(|| {
            panic!("the global gemfile setting must be refused: {envelope}\nstderr:\n{stderr}")
        });
    let detail = refusal["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("global bundler config") && detail.contains("--global"),
        "the refusal must name the global setting and its remedy: {detail}"
    );
    assert_eq!(
        hosted_pinned(&envelope),
        0,
        "nothing redirected: {envelope}"
    );
    assert_eq!(
        std::fs::read(proj.join("Gemfile")).unwrap(),
        pristine_gemfile,
        "the Gemfile bundler ignores must be byte-identical"
    );
    assert_eq!(
        std::fs::read(proj.join("Gemfile.lock")).unwrap(),
        pristine_lock,
        "the lock must be byte-identical"
    );
    if let Ok(doc) = std::fs::read_to_string(&vex_path) {
        assert!(
            !doc.contains(PURL),
            "nothing may be attested for a gem bundler installs unpatched:\n{doc}"
        );
    }
    assert_ne!(code, 0, "nothing was patched or attested: {envelope}");
}

/// Empty higher-tier gemfile settings shadow the global alternative but
/// leave Bundler's default manifest (or an existing nonempty env value)
/// active. A valid project must not be refused because of that unused file.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_empty_gemfile_setting_shadows_global_alternative() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    for (label, local, env_gemfile) in [
        ("empty-env", false, Some("")),
        ("empty-local", true, None),
        ("empty-local-with-env", true, Some("Gemfile")),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let alternate = proj.join("Gemfile.next");
        std::fs::write(&alternate, "source 'https://rubygems.org'\n").unwrap();
        let original_alternate = std::fs::read(&alternate).unwrap();
        if local {
            std::fs::create_dir(proj.join(".bundle")).unwrap();
            std::fs::write(proj.join(".bundle/config"), "---\nBUNDLE_GEMFILE: \"\"\n").unwrap();
        }
        let global = tmp.path().join("global-config");
        std::fs::write(&global, "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n").unwrap();
        let mut env = vec![("BUNDLE_USER_CONFIG", global.to_str().unwrap())];
        if let Some(value) = env_gemfile {
            env.push(("BUNDLE_GEMFILE", value));
        }
        let (code, stdout, stderr) = common::run_with_env(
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
            &env,
        );
        assert_eq!(code, 0, "{label}: stdout:\n{stdout}\nstderr:\n{stderr}");
        let envelope = common::parse_json_envelope(&stdout);
        assert_eq!(hosted_pinned(&envelope), 1, "{label}: {envelope}");
        assert!(
            std::fs::read_to_string(proj.join("Gemfile"))
                .unwrap()
                .contains("/patch-registry/gem/"),
            "{label}: the active Gemfile must receive the patch source"
        );
        assert_eq!(std::fs::read(&alternate).unwrap(), original_alternate);
    }
}

/// 7. Manifest-less VEX (no `.socket/manifest.json` — hosted never writes
/// one) over the stale-install scenario, before and after the prescribed
/// fix. The two post-install lock shapes are the ones REAL bundler writes
/// (captured in e2e_redirect_gem_build's version matrix).
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_manifest_less_vex_follows_the_installed_tree() {
    use vex_e2e_common::{
        assert_absent, assert_attested, assert_not_attested, run_vex, strip_ledgers,
        strip_manifest, Marker, VexRun,
    };
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let bin = vex_e2e_common::binary();
    let vulns: &[(&str, &[&str])] = &[(GHSA, &["CVE-2026-4444"])];
    let base = VexRun {
        api_url: Some(server.uri()),
        api_token: Some("fake".into()),
        org: Some(ORG.into()),
        // The fixture's hosted URLs are on the mock origin, not the Socket
        // patch host discovery allowlists by default.
        patch_server_url: Some(server.uri()),
        product: Some("pkg:gem/app@1.0.0".into()),
        ..VexRun::default()
    };
    let requests = || async {
        server
            .received_requests()
            .await
            .map(|r| r.len())
            .unwrap_or(0)
    };

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let pristine_gemfile = std::fs::read(proj.join("Gemfile")).unwrap();
    let pristine_lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();
    let (gem_dir, _, _) = materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);
    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(code, 0, "hosted scan:\n{stdout}\n{stderr}");
    assert_eq!(
        stale_warnings(&common::parse_json_envelope(&stdout)).len(),
        1
    );
    strip_manifest(&proj);
    assert!(
        !proj.join(".socket/vendor/redirect-state.json").exists(),
        "hosted mode writes no redirect ledger"
    );

    // Stale: the scan converged the lock with the Gemfile, so the pin is
    // discovered from the lock — and judged against the installed tree,
    // which still holds the upstream copy. Nothing is attested, and the
    // run says why.
    strip_ledgers(&proj);
    let out = run_vex(&bin, &proj, &base);
    assert_eq!(out.code, Some(1), "stale install: {out}");
    assert_not_attested(&out.envelope, PURL, "not_applied");
    assert_absent(out.doc.as_ref(), PURL);

    // The prescribed re-install: patched tree + the lock bundler writes.
    let index_url = format!("{}/patch-registry/gem/{TOKEN}/{UUID}/", server.uri());
    let separate = format!(
        "GEM\n  remote: {index_url}\n  specs:\n    {DEP} ({DEP_VERSION})\n\n\
         GEM\n  remote: https://rubygems.org/\n  specs:\n\n\
         PLATFORMS\n  ruby\n\nDEPENDENCIES\n  {DEP} (= {DEP_VERSION})!\n\n\
         BUNDLED WITH\n   2.6.9\n"
    );
    let merged = format!(
        "GEM\n  remote: https://rubygems.org/\n  remote: {index_url}\n  specs:\n    \
         {DEP} ({DEP_VERSION})\n\nPLATFORMS\n  ruby\n\n\
         DEPENDENCIES\n  {DEP} (= {DEP_VERSION})!\n\nBUNDLED WITH\n   1.17.3\n"
    );
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), PATCHED_LIB).unwrap();
    for (shape, lock) in [
        ("bundler >= 2.2", &separate),
        ("bundler <= 2.1 merged", &merged),
    ] {
        std::fs::write(proj.join("Gemfile.lock"), lock).unwrap();
        let out = run_vex(&bin, &proj, &base);
        assert_eq!(out.code, Some(0), "{shape}, ledger-less: {out}");
        assert_attested(out.doc(), PURL, UUID, Marker::Redirected, vulns);

        let before = requests().await;
        let mut offline = base.clone();
        offline.offline = true;
        let out = run_vex(&bin, &proj, &offline);
        assert_eq!(out.code, Some(1), "{shape}, offline: {out}");
        assert_not_attested(&out.envelope, PURL, "record_unavailable");
        assert_eq!(requests().await, before, "{shape}: --offline made requests");
    }

    // Tampered installed tree: installed evidence wins over the wiring.
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), "tampered\n").unwrap();
    let out = run_vex(&bin, &proj, &base);
    assert_eq!(out.code, Some(1), "tampered: {out}");
    assert_not_attested(&out.envelope, PURL, "hash_mismatch");
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), PATCHED_LIB).unwrap();

    // Reverted pair (the patched install kept): nothing wires the patch any
    // more, so nothing attests it — verified or not.
    std::fs::write(proj.join("Gemfile"), &pristine_gemfile).unwrap();
    std::fs::write(proj.join("Gemfile.lock"), &pristine_lock).unwrap();
    for no_verify in [false, true] {
        let mut run = base.clone();
        run.no_verify = no_verify;
        let out = run_vex(&bin, &proj, &run);
        assert_ne!(out.code, Some(0), "reverted no_verify={no_verify}: {out}");
        assert_absent(out.doc.as_ref(), PURL);
    }
}

/// #709: `bundle config set --local path <dir>` with `<dir>` OUTSIDE the
/// project. The crawler refuses that root as an apply write target (a
/// committed `.bundle/config` is untrusted), but bundler installs into and
/// loads from it, so the read-only guard must still look there: the stale
/// copy warns with the project-local remedy, and the same run's `--vex`
/// does not attest the purl.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_stale_install_under_out_of_tree_config_path_is_not_attested() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let bundle = tmp.path().join("outside bundle");
    std::fs::create_dir_all(proj.join(".bundle")).unwrap();
    write_manifest_pair(&proj);
    std::fs::write(
        proj.join(".bundle").join("config"),
        format!("---\nBUNDLE_PATH: \"{}\"\n", bundle.display()),
    )
    .unwrap();
    let gem_dir = bundle
        .join("ruby")
        .join("3.3.0")
        .join("gems")
        .join(format!("{DEP}-{DEP_VERSION}"));
    std::fs::create_dir_all(gem_dir.join("lib")).unwrap();
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), UPSTREAM_LIB).unwrap();
    cache_archive(&bundle.join("ruby").join("3.3.0"), UPSTREAM_ARCHIVE);

    let vex_path = proj.join("out.vex.json");
    let (code, stdout, stderr) = common::run_with_env(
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
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    let warnings = stale_warnings(&env);
    assert_eq!(warnings.len(), 1, "{env}");
    assert!(
        warnings[0].contains(&gem_dir.display().to_string()),
        "the warning must name the configured install: {}",
        warnings[0]
    );
    assert!(
        warnings[0].contains("or remove ") && !warnings[0].contains("shared gem home"),
        "the project's own bundle path takes the project-local remedy: {}",
        warnings[0]
    );
    if let Ok(doc) = std::fs::read_to_string(&vex_path) {
        assert!(!doc.contains(PURL), "stale purl attested:\n{doc}");
    }
    assert_ne!(
        code, 0,
        "an all-stale --vex run must fail, not attest.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // Read-only: the refused root is never written.
    assert_eq!(
        std::fs::read_to_string(gem_dir.join("lib").join("stale_probe_gem.rb")).unwrap(),
        UPSTREAM_LIB
    );
}

/// Lay down a stale UNPATCHED copy in a machine gem home (`<home>/gems/…`,
/// plus its cache `.gem` and specifications entry) and a fake `gem` on
/// `<bin_dir>` whose `gem env gemdir` answers that home (and whose
/// `gempath` fails), so the crawler's `gem env` fallback resolves to
/// exactly this one home. Returns the installed gem dir.
#[cfg(unix)]
fn stage_system_home_copy(home: &Path, bin_dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let gem_dir = home.join("gems").join(format!("{DEP}-{DEP_VERSION}"));
    std::fs::create_dir_all(gem_dir.join("lib")).unwrap();
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), UPSTREAM_LIB).unwrap();
    std::fs::create_dir_all(home.join("cache")).unwrap();
    std::fs::write(
        home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem")),
        UPSTREAM_ARCHIVE,
    )
    .unwrap();
    std::fs::create_dir_all(home.join("specifications")).unwrap();
    std::fs::write(
        home.join("specifications")
            .join(format!("{DEP}-{DEP_VERSION}.gemspec")),
        "# stub gemspec\n",
    )
    .unwrap();
    std::fs::create_dir_all(bin_dir).unwrap();
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = env ] && [ \"$2\" = gemdir ]; then\n  printf '%s\\n' \"{}\"\n  exit 0\nfi\nexit 1\n",
        home.display()
    );
    let bin = bin_dir.join("gem");
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    gem_dir
}

/// One `scan --mode hosted --json --vex` run over `proj` with `PATH`
/// narrowed to `bin_dir` (the fake `gem`) plus `extra_env`.
#[cfg(unix)]
fn hosted_vex_scan_with_gem_on_path(
    proj: &Path,
    api: &str,
    bin_dir: &Path,
    extra_env: &[(&str, &str)],
) -> (i32, serde_json::Value, String, PathBuf) {
    let vex_path = proj.join("out.vex.json");
    let path_env = bin_dir.to_str().unwrap().to_string();
    let mut env: Vec<(&str, &str)> = vec![("PATH", path_env.as_str())];
    env.extend_from_slice(extra_env);
    let (code, stdout, stderr) = common::run_with_env(
        proj,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            api,
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
        &env,
    );
    let env = common::parse_json_envelope(&stdout);
    (code, env, stderr, vex_path)
}

/// #1001: the project sets an explicit Bundler install `path` (local config
/// or env `BUNDLE_PATH`) that isn't installed yet, as on every fresh clone
/// or cold CI cache. Bundler then fetches non-default gems into that path
/// and never reuses a copy in the machine's `gem env` home, so an unpatched
/// copy there is not stale for this project: no warning, and the same
/// run's `--vex` attests the purl (exit 0).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_explicit_bundle_path_ignores_system_home_copy() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    for via_env in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let extra: &[(&str, &str)] = if via_env {
            &[("BUNDLE_PATH", "vendor/bundle")]
        } else {
            std::fs::create_dir_all(proj.join(".bundle")).unwrap();
            std::fs::write(
                proj.join(".bundle").join("config"),
                "---\nBUNDLE_PATH: \"vendor/bundle\"\n",
            )
            .unwrap();
            &[]
        };
        let bin_dir = tmp.path().join("fake-bin");
        let system_copy = stage_system_home_copy(&tmp.path().join("system-home"), &bin_dir);

        let (code, env, stderr, vex_path) =
            hosted_vex_scan_with_gem_on_path(&proj, &server.uri(), &bin_dir, extra);
        assert!(
            stale_warnings(&env).is_empty(),
            "via_env={via_env}: bundler never reuses {} under an explicit path: {env}",
            system_copy.display()
        );
        assert_eq!(
            code, 0,
            "via_env={via_env}: the run must attest, not fail.\nenvelope: {env}\nstderr:\n{stderr}"
        );
        let doc = std::fs::read_to_string(&vex_path).expect("VEX written");
        assert!(
            doc.contains(PURL),
            "via_env={via_env}: purl not attested:\n{doc}"
        );
    }
}

/// #1001 control: with no Bundler `path` setting, `bundle install` installs
/// into and reuses the `gem env` home, so a stale copy there still warns
/// (shared-home flavor) and stays out of the same run's VEX. The same holds
/// when a local `path.system: true` outranks an env `BUNDLE_PATH`: Bundler's
/// first deciding tier turns system gems back on.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_system_install_still_flags_system_home_copy() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    for local_system_over_env_path in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let extra: &[(&str, &str)] = if local_system_over_env_path {
            std::fs::create_dir_all(proj.join(".bundle")).unwrap();
            std::fs::write(
                proj.join(".bundle").join("config"),
                "---\nBUNDLE_PATH__SYSTEM: \"true\"\n",
            )
            .unwrap();
            &[("BUNDLE_PATH", "vendor/bundle")]
        } else {
            &[]
        };
        let bin_dir = tmp.path().join("fake-bin");
        let system_copy = stage_system_home_copy(&tmp.path().join("system-home"), &bin_dir);

        let (code, env, stderr, vex_path) =
            hosted_vex_scan_with_gem_on_path(&proj, &server.uri(), &bin_dir, extra);
        let case = format!("local_system_over_env_path={local_system_over_env_path}");
        let warnings = stale_warnings(&env);
        assert_eq!(warnings.len(), 1, "{case}: {env}");
        assert!(
            warnings[0].contains(&system_copy.display().to_string())
                && warnings[0].contains("shared gem home"),
            "{case}: {}",
            warnings[0]
        );
        if let Ok(doc) = std::fs::read_to_string(&vex_path) {
            assert!(!doc.contains(PURL), "{case}: stale purl attested:\n{doc}");
        }
        assert_ne!(
            code, 0,
            "{case}: an all-stale --vex run must fail.\nstderr:\n{stderr}"
        );
    }
}

/// #729: run from the project root with `--cwd` left at its default (`.`).
/// The project's own `vendor/bundle` is project-local whatever spelling
/// `--cwd` has, so the stale copy there takes the delete-list remedy (not
/// the "shared gem home" caveat), and the committed `vendor/cache`
/// archive is folded into that warning instead of warning separately.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_default_cwd_keeps_project_local_remedy() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    materialize_installed_gem(&proj, "3.3.0", UPSTREAM_LIB);
    std::fs::create_dir_all(proj.join("vendor").join("cache")).unwrap();
    std::fs::write(
        proj.join("vendor")
            .join("cache")
            .join(format!("{DEP}-{DEP_VERSION}.gem")),
        UPSTREAM_ARCHIVE,
    )
    .unwrap();

    for cwd_args in [&[][..], &["--cwd", "."][..]] {
        let mut args = vec!["scan", "--mode", "hosted", "--json", "--yes", "--api-url"];
        let uri = server.uri();
        args.push(&uri);
        args.extend_from_slice(&["--org", ORG, "--api-token", "fake"]);
        args.extend_from_slice(cwd_args);
        let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
        assert_eq!(
            code, 0,
            "args={args:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = common::parse_json_envelope(&stdout);
        let warnings = stale_warnings(&env);
        assert_eq!(
            warnings.len(),
            1,
            "args={args:?}: one project-local warning with the cache archive folded in: {env}"
        );
        let detail = &warnings[0];
        assert!(
            detail.contains("or remove ") && !detail.contains("shared gem home"),
            "args={args:?}: the project's own vendor/bundle is project-local: {detail}"
        );
        let cache_archive = Path::new("vendor")
            .join("cache")
            .join(format!("{DEP}-{DEP_VERSION}.gem"));
        assert!(
            detail.contains(&cache_archive.display().to_string()),
            "args={args:?}: the committed cache archive belongs in the delete list: {detail}"
        );
    }
}

/// #1109: `deployment` (local config, env or global config) stops Bundler
/// using system gems without an explicit `path`: it installs into
/// `vendor/bundle`. On a fresh checkout that store doesn't exist yet, but
/// `bundle install` still fetches into it and never reuses the `gem env`
/// copy, so it is not stale: no warning, and the same run's `--vex`
/// attests the purl.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_deployment_ignores_system_home_copy() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let cases: &[(&str, Option<&str>, &[(&str, &str)])] = &[
        ("local deployment", Some("BUNDLE_DEPLOYMENT: \"true\""), &[]),
        ("env deployment", None, &[("BUNDLE_DEPLOYMENT", "true")]),
        (
            "global deployment",
            None,
            &[("BUNDLE_USER_CONFIG", "../user-bundle-config")],
        ),
    ];
    for (case, local, extra) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        if let Some(line) = local {
            std::fs::create_dir_all(proj.join(".bundle")).unwrap();
            std::fs::write(
                proj.join(".bundle").join("config"),
                format!("---\n{line}\n"),
            )
            .unwrap();
        }
        std::fs::write(
            tmp.path().join("user-bundle-config"),
            "---\nBUNDLE_DEPLOYMENT: \"true\"\n",
        )
        .unwrap();
        let bin_dir = tmp.path().join("fake-bin");
        let system_copy = stage_system_home_copy(&tmp.path().join("system-home"), &bin_dir);

        let (code, env, stderr, vex_path) =
            hosted_vex_scan_with_gem_on_path(&proj, &server.uri(), &bin_dir, extra);
        assert!(
            stale_warnings(&env).is_empty(),
            "{case}: bundler never reuses {}: {env}",
            system_copy.display()
        );
        assert_eq!(
            code, 0,
            "{case}: the run must attest, not fail.\nenvelope: {env}\nstderr:\n{stderr}"
        );
        let doc = std::fs::read_to_string(&vex_path).expect("VEX written");
        assert!(doc.contains(PURL), "{case}: purl not attested:\n{doc}");
    }
}

/// #1109 controls: a falsy `deployment`, or a higher tier that decides
/// the path with system gems on (`path.system`, or a falsy
/// `disable_shared_gems`), leaves Bundler on the system gems, so the stale
/// `gem env` copy still warns and stays out of the VEX. So do the
/// `.bundle`-default flags: Bundler 2.x honors only
/// `default_install_uses_path` and Bundler 4.x only `simulate_version 5`,
/// and a scan can't tell which Bundler runs, so it keeps judging the
/// system home rather than risk skipping a copy Bundler loads.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_system_gems_settings_still_flag_system_home_copy() {
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let cases: &[(&str, Option<&str>, &[(&str, &str)])] = &[
        (
            "local deployment false over env deployment",
            Some("BUNDLE_DEPLOYMENT: \"false\""),
            &[("BUNDLE_DEPLOYMENT", "true")],
        ),
        (
            "local path.system over env deployment",
            Some("BUNDLE_PATH__SYSTEM: \"true\""),
            &[("BUNDLE_DEPLOYMENT", "true")],
        ),
        (
            "local disable_shared_gems false over env deployment",
            Some("BUNDLE_DISABLE_SHARED_GEMS: \"false\""),
            &[("BUNDLE_DEPLOYMENT", "true")],
        ),
        (
            "local simulate_version 5",
            Some("BUNDLE_SIMULATE_VERSION: \"5\""),
            &[],
        ),
        (
            "local default_install_uses_path",
            Some("BUNDLE_DEFAULT_INSTALL_USES_PATH: \"true\""),
            &[],
        ),
    ];
    for (case, local, extra) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        if let Some(line) = local {
            std::fs::create_dir_all(proj.join(".bundle")).unwrap();
            std::fs::write(
                proj.join(".bundle").join("config"),
                format!("---\n{line}\n"),
            )
            .unwrap();
        }
        let bin_dir = tmp.path().join("fake-bin");
        let system_copy = stage_system_home_copy(&tmp.path().join("system-home"), &bin_dir);

        let (code, env, stderr, vex_path) =
            hosted_vex_scan_with_gem_on_path(&proj, &server.uri(), &bin_dir, extra);
        let warnings = stale_warnings(&env);
        assert_eq!(warnings.len(), 1, "{case}: {env}");
        assert!(
            warnings[0].contains(&system_copy.display().to_string()),
            "{case}: {}",
            warnings[0]
        );
        if let Ok(doc) = std::fs::read_to_string(&vex_path) {
            assert!(!doc.contains(PURL), "{case}: stale purl attested:\n{doc}");
        }
        assert_ne!(code, 0, "{case}: stderr:\n{stderr}");
    }
}

/// The lock `bundle install` writes once the hosted pin is installed
/// (bundler >= 2.2: a separate patch-registry `GEM` section).
fn converged_lock(api: &str) -> String {
    let index_url = format!("{api}/patch-registry/gem/{TOKEN}/{UUID}/");
    format!(
        "GEM\n  remote: {index_url}\n  specs:\n    {DEP} ({DEP_VERSION})\n\n\
         GEM\n  remote: https://rubygems.org/\n  specs:\n\n\
         PLATFORMS\n  ruby\n\nDEPENDENCIES\n  {DEP} (= {DEP_VERSION})!\n\n\
         BUNDLED WITH\n   2.6.9\n"
    )
}

/// #1098 (and #1109 for standalone `vex`): when Bundler doesn't use system
/// gems for the project, standalone `vex` must not judge the unused,
/// unpatched copy in the `gem env` home. Each case scans, converges the
/// lock the way `bundle install` would, then runs a manifest-less `vex`
/// with the same fake `gem` on `PATH`:
///
/// - a fresh checkout under an explicit `path` (env, local or global
///   config) or `deployment`, nothing installed yet: attested from the
///   lock;
/// - an installed `BUNDLE_PATH: gems` holding the PATCHED copy: verified.
///
/// The control, where Bundler does use system gems, still refuses the
/// unpatched system copy with `not_applied`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_standalone_vex_ignores_unused_system_home_copy() {
    use vex_e2e_common::{
        assert_attested, assert_not_attested, run_vex, strip_ledgers, strip_manifest, Marker,
        VexRun,
    };
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let bin = vex_e2e_common::binary();
    let vulns: &[(&str, &[&str])] = &[(GHSA, &["CVE-2026-4444"])];

    enum Config {
        None,
        Local(&'static str),
        Env(&'static str, &'static str),
        Global(&'static str),
    }
    let cases: &[(&str, Config, bool, bool)] = &[
        // (case, config, install the patched copy under `gems/`, attests)
        (
            "fresh, local path",
            Config::Local("BUNDLE_PATH: \"vendor/bundle\""),
            false,
            true,
        ),
        (
            "fresh, env path",
            Config::Env("BUNDLE_PATH", "vendor/bundle"),
            false,
            true,
        ),
        (
            "fresh, global path",
            Config::Global("BUNDLE_PATH: \"vendor/bundle\""),
            false,
            true,
        ),
        (
            "fresh, local deployment",
            Config::Local("BUNDLE_DEPLOYMENT: \"true\""),
            false,
            true,
        ),
        (
            "installed, local path gems",
            Config::Local("BUNDLE_PATH: \"gems\""),
            true,
            true,
        ),
        ("control, system gems", Config::None, false, false),
    ];
    for (case, config, install, attests) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let bin_dir = tmp.path().join("fake-bin");
        stage_system_home_copy(&tmp.path().join("system-home"), &bin_dir);
        let global_config = tmp.path().join("user-bundle-config");
        let mut envs: Vec<(String, std::ffi::OsString)> =
            vec![("PATH".into(), bin_dir.clone().into_os_string())];
        match config {
            Config::None => {}
            Config::Local(line) => {
                std::fs::create_dir_all(proj.join(".bundle")).unwrap();
                std::fs::write(
                    proj.join(".bundle").join("config"),
                    format!("---\n{line}\n"),
                )
                .unwrap();
            }
            Config::Env(k, v) => envs.push(((*k).into(), (*v).into())),
            Config::Global(line) => {
                std::fs::write(&global_config, format!("---\n{line}\n")).unwrap();
                envs.push(("BUNDLE_USER_CONFIG".into(), global_config.clone().into()));
            }
        }
        let scan_env: Vec<(&str, &str)> = envs
            .iter()
            .filter(|(k, _)| k != "PATH")
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
            .collect();
        let (code, env, stderr, _) =
            hosted_vex_scan_with_gem_on_path(&proj, &server.uri(), &bin_dir, &scan_env);
        assert_eq!(
            code == 0,
            *attests,
            "{case}: hosted scan --vex.\nenvelope: {env}\nstderr:\n{stderr}"
        );
        strip_manifest(&proj);
        strip_ledgers(&proj);
        std::fs::write(proj.join("Gemfile.lock"), converged_lock(&server.uri())).unwrap();
        if *install {
            let gem_dir = proj
                .join("gems")
                .join("ruby")
                .join("3.3.0")
                .join("gems")
                .join(format!("{DEP}-{DEP_VERSION}"));
            std::fs::create_dir_all(gem_dir.join("lib")).unwrap();
            std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), PATCHED_LIB).unwrap();
        }

        let run = VexRun {
            api_url: Some(server.uri()),
            api_token: Some("fake".into()),
            org: Some(ORG.into()),
            patch_server_url: Some(server.uri()),
            product: Some("pkg:gem/app@1.0.0".into()),
            envs,
            ..VexRun::default()
        };
        let out = run_vex(&bin, &proj, &run);
        if *attests {
            assert_eq!(out.code, Some(0), "{case}: {out}");
            assert_attested(out.doc(), PURL, UUID, Marker::Redirected, vulns);
        } else {
            assert_eq!(out.code, Some(1), "{case}: {out}");
            assert_not_attested(&out.envelope, PURL, "not_applied");
        }
    }
}

/// #2531: `BUNDLE_PATH` is exported on the machine (a Docker image's
/// `ENV BUNDLE_PATH=/gems`) and the project's app config sets a `path` of
/// its own, as after the remedy the stale-install warning prints
/// (`bundle config set --local path vendor/bundle`). Bundler reads the app
/// config first and never loads the environment's gem home for this
/// project, so the upstream copy there is not stale for it: no warning,
/// the same run's `--vex` attests the purl, and so does a standalone
/// `vex`.
///
/// The control, the same machine without the app config, still warns about
/// that home and attests nothing.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_app_config_path_ignores_the_shadowed_env_bundle_path_home() {
    use vex_e2e_common::{
        assert_attested, assert_not_attested, run_vex, strip_ledgers, strip_manifest, Marker,
        VexRun,
    };
    let server = MockServer::start().await;
    mount_api(&server, None).await;
    let bin = vex_e2e_common::binary();
    let vulns: &[(&str, &[&str])] = &[(GHSA, &["CVE-2026-4444"])];

    for shadowed in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        if shadowed {
            std::fs::create_dir_all(proj.join(".bundle")).unwrap();
            std::fs::write(
                proj.join(".bundle").join("config"),
                "---\nBUNDLE_PATH: \"vendor/bundle\"\n",
            )
            .unwrap();
        }
        // The environment's gem home holds the upstream gem. No `gem` is on
        // `PATH`, so no `gem env` home is in play.
        let env_home = tmp.path().join("env-gems");
        let env_copy = stage_system_home_copy(&env_home, &tmp.path().join("unused-bin"));
        let bin_dir = tmp.path().join("empty-bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bundle_path = env_home.to_str().unwrap();

        let (code, env, stderr, vex_path) = hosted_vex_scan_with_gem_on_path(
            &proj,
            &server.uri(),
            &bin_dir,
            &[("BUNDLE_PATH", bundle_path)],
        );
        let warnings = stale_warnings(&env);
        if shadowed {
            assert!(
                warnings.is_empty(),
                "bundler never loads {} under the app config's path: {env}",
                env_copy.display()
            );
            assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
            let doc = std::fs::read_to_string(&vex_path).expect("VEX written");
            assert!(doc.contains(PURL), "purl not attested:\n{doc}");
        } else {
            assert_eq!(warnings.len(), 1, "control: {env}");
            assert!(
                warnings[0].contains(&env_copy.display().to_string()),
                "control: {warnings:?}"
            );
            assert_ne!(code, 0, "control: envelope: {env}\nstderr:\n{stderr}");
            assert!(!vex_path.exists(), "control: no VEX document");
        }

        // Standalone `vex` over the committed state, after the install that
        // converges the lock.
        strip_manifest(&proj);
        strip_ledgers(&proj);
        std::fs::write(proj.join("Gemfile.lock"), converged_lock(&server.uri())).unwrap();
        let run = VexRun {
            api_url: Some(server.uri()),
            api_token: Some("fake".into()),
            org: Some(ORG.into()),
            patch_server_url: Some(server.uri()),
            product: Some("pkg:gem/app@1.0.0".into()),
            envs: vec![
                ("PATH".into(), bin_dir.clone().into_os_string()),
                ("BUNDLE_PATH".into(), env_home.clone().into_os_string()),
            ],
            ..VexRun::default()
        };
        let out = run_vex(&bin, &proj, &run);
        if shadowed {
            assert_eq!(out.code, Some(0), "{out}");
            assert_attested(out.doc(), PURL, UUID, Marker::Redirected, vulns);
        } else {
            assert_eq!(out.code, Some(1), "control: {out}");
            assert_not_attested(&out.envelope, PURL, "not_applied");
        }
    }
}

// ── refresh ───────────────────────────────────────────────────────────

/// A real `.gem` of the fixture gem whose `lib/stale_probe_gem.rb` is
/// `lib`: the outer tar RubyGems reads, with the gemspec YAML
/// (`metadata.gz`, the same bytes for every build, as the patch service
/// keeps it) and the package tree (`data.tar.gz`).
fn real_gem(lib: &str) -> Vec<u8> {
    real_gem_for(lib, "ruby")
}

/// [`real_gem`] built for `platform`: `ruby`, or the platform of a
/// precompiled gem (`<name>-<version>-<platform>.gem`).
fn real_gem_for(lib: &str, platform: &str) -> Vec<u8> {
    real_gem_with(lib, platform, &[])
}

/// [`real_gem_for`] whose package tree also holds the files `added`, as
/// `(path, text)`: what a patch that adds a file puts in the patched gem.
fn real_gem_with(lib: &str, platform: &str, added: &[(&str, &str)]) -> Vec<u8> {
    use std::io::Write as _;
    fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }
    fn tar_of(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, bytes) in members {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, name, *bytes).unwrap();
        }
        tar.into_inner().unwrap()
    }
    let metadata = format!(
        "--- !ruby/object:Gem::Specification\nname: {DEP}\nversion: \
         !ruby/object:Gem::Version\n  version: {DEP_VERSION}\nplatform: {platform}\nauthors:\n- \
         e2e\nbindir: bin\ndependencies: []\nexecutables: []\nextensions: []\nfiles:\n- \
         lib/stale_probe_gem.rb\nrequire_paths:\n- lib\nrubygems_version: 3.6.9\n"
    );
    let mut data = vec![("lib/stale_probe_gem.rb", lib.as_bytes())];
    data.extend(added.iter().map(|(path, text)| (*path, text.as_bytes())));
    tar_of(&[
        ("metadata.gz", &gz(metadata.as_bytes())),
        ("data.tar.gz", &gz(&tar_of(&data))),
    ])
}

fn sha256_of(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// The patch registry's download route for the fixture gem, serving `body`.
async fn serve_patched_gem(server: &MockServer, body: Vec<u8>) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/patch-registry/gem/{TOKEN}/{UUID}/gems/{DEP}-{DEP_VERSION}.gem"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/octet-stream"))
        .mount(server)
        .await;
}

/// A real install of the fixture gem under `home`: the gem dir, the
/// archive RubyGems installed it from, and a gemspec that builds nothing.
fn install_real_gem(home: &Path, lib: &str) -> PathBuf {
    install_real_gem_for(home, lib, "ruby")
}

/// [`install_real_gem`] of the build for `platform`: RubyGems names a
/// platform gem's dir, archive and gemspec `<name>-<version>-<platform>`.
fn install_real_gem_for(home: &Path, lib: &str, platform: &str) -> PathBuf {
    let leaf = match platform {
        "ruby" => format!("{DEP}-{DEP_VERSION}"),
        platform => format!("{DEP}-{DEP_VERSION}-{platform}"),
    };
    let gem_dir = home.join("gems").join(&leaf);
    std::fs::create_dir_all(gem_dir.join("lib")).unwrap();
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), lib).unwrap();
    std::fs::create_dir_all(home.join("cache")).unwrap();
    std::fs::write(
        home.join("cache").join(format!("{leaf}.gem")),
        real_gem_for(lib, platform),
    )
    .unwrap();
    std::fs::create_dir_all(home.join("specifications")).unwrap();
    std::fs::write(
        home.join("specifications").join(format!("{leaf}.gemspec")),
        format!(
            "Gem::Specification.new do |s|\n  s.name = \"{DEP}\".freeze\n  s.version = \
             \"{DEP_VERSION}\".freeze\n  s.require_paths = [\"lib\".freeze]\nend\n"
        ),
    )
    .unwrap();
    gem_dir
}

fn project_home(proj: &Path) -> PathBuf {
    proj.join("vendor")
        .join("bundle")
        .join("ruby")
        .join("3.3.0")
}

fn warnings_with_code(env: &serde_json::Value, code: &str) -> Vec<String> {
    env["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["code"] == code)
        .map(|w| w["detail"].as_str().unwrap_or_default().to_string())
        .collect()
}

fn installed_lib(gem_dir: &Path) -> String {
    std::fs::read_to_string(gem_dir.join("lib").join("stale_probe_gem.rb")).unwrap()
}

fn scan_args<'a>(proj: &'a Path, api: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "scan",
        "--mode",
        "hosted",
        "--yes",
        "--cwd",
        proj.to_str().expect("utf8 tmp path"),
        "--api-url",
        api,
        "--org",
        ORG,
        "--api-token",
        "fake",
    ];
    args.extend_from_slice(extra);
    args
}

/// The whole point: after `scan`, with no further command, the project's
/// installed gem and both archives ARE the patched gem (so `bundle exec`
/// loads it, and every reinstall flavor reinstalls it), the same run's
/// `--vex` attests it once the probe re-verified it, and a re-scan has
/// nothing left to say.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_replaces_a_stale_project_install_and_its_archives() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let leaf = format!("{DEP}-{DEP_VERSION}");
    let spec = home.join("specifications").join(format!("{leaf}.gemspec"));
    let spec_before = std::fs::read(&spec).unwrap();
    // A committed `bundle cache` of the upstream gem.
    let committed = proj
        .join("vendor")
        .join("cache")
        .join(format!("{leaf}.gem"));
    std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
    std::fs::write(&committed, real_gem(UPSTREAM_LIB)).unwrap();

    let vex_path = proj.join("out.vex.json");
    let uri = server.uri();
    let args = scan_args(
        &proj,
        &uri,
        &[
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
    );
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 1, "{env}");
    assert!(
        stale_warnings(&env).is_empty(),
        "nothing is left stale: {env}"
    );
    let notes = warnings_with_code(&env, "redirect_gem_install_refreshed");
    assert_eq!(
        notes.len(),
        2,
        "the install and the committed archive: {env}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&gem_dir.display().to_string()))
            && notes
                .iter()
                .any(|n| n.contains(&committed.display().to_string())),
        "{notes:?}"
    );

    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    assert_eq!(
        std::fs::read(home.join("cache").join(format!("{leaf}.gem"))).unwrap(),
        patched,
        "the archive RubyGems reinstalls from is the patched one"
    );
    assert_eq!(std::fs::read(&committed).unwrap(), patched);
    assert_eq!(std::fs::read(&spec).unwrap(), spec_before);
    assert!(
        !home.join(".socket-patch-refresh").exists(),
        "no stage left"
    );
    let doc = std::fs::read_to_string(&vex_path).expect("VEX written");
    assert!(doc.contains(PURL), "the refreshed copy is attested:\n{doc}");

    // Human re-scan: nothing to refresh, nothing to warn about.
    let args = scan_args(&proj, &uri, &[]);
    let (code, _, stderr) = common::run_with_env(&proj, &args, &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !stderr.contains("still unpatched") && !stderr.contains("Replaced"),
        "a re-scan has nothing to refresh or to warn about:\n{stderr}"
    );
}

/// #2242: what the `rm -f <gemspec> <archive> && bundle install` remedy
/// left in the tree of an earlier Ruby (`vendor/bundle/ruby/3.2.0` beside
/// the `ruby/3.3.0` the project now installs into): the unpatched gem dir,
/// with no gemspec and no archive. `bundle install` never replaces it, and
/// a re-scan cannot refresh it. The scan's remedy is then the directory
/// itself, and following it leaves nothing to warn about.
#[tokio::test(flavor = "multi_thread")]
async fn a_gem_dir_left_without_its_gemspec_is_named_as_the_thing_to_remove() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    // The running Ruby's tree holds the patched gem already.
    let home = project_home(&proj);
    let current = install_real_gem(&home, PATCHED_LIB);
    // The earlier Ruby's tree, after the old remedy.
    let old_home = home.with_file_name("3.2.0");
    let leftover = install_real_gem(&old_home, UPSTREAM_LIB);
    let leaf = format!("{DEP}-{DEP_VERSION}");
    std::fs::remove_file(
        old_home
            .join("specifications")
            .join(format!("{leaf}.gemspec")),
    )
    .unwrap();
    std::fs::remove_file(old_home.join("cache").join(format!("{leaf}.gem"))).unwrap();

    let uri = server.uri();
    let args = scan_args(&proj, &uri, &[]);
    let (code, _, stderr) = common::run_with_env(&proj, &args, &[]);
    assert_eq!(code, 0, "{stderr}");
    let command = format!("Run `rm -rf {} && bundle install`", shell_word(&leftover));
    assert!(stderr.contains(&command), "{stderr}");
    assert!(
        !stderr.contains("Re-run `socket-patch scan`") && !stderr.contains("rm -f "),
        "no retry that fails the same way, no file that is not there:\n{stderr}"
    );
    assert_eq!(installed_lib(&leftover), UPSTREAM_LIB, "left as it was");

    let args = scan_args(&proj, &uri, &["--json"]);
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    let stale = stale_warnings(&env);
    assert_eq!(stale.len(), 1, "{env}");
    assert!(
        stale[0].contains(&format!(
            "Remove {} and run `bundle install`",
            leftover.display()
        )),
        "{stale:?}"
    );

    // The remedy's `rm -rf` (its `bundle install` has nothing to install:
    // the running Ruby's tree is complete).
    std::fs::remove_dir_all(&leftover).unwrap();
    let args = scan_args(&proj, &uri, &[]);
    let (code, _, stderr) = common::run_with_env(&proj, &args, &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("still unpatched"), "{stderr}");
    assert_eq!(installed_lib(&current), PATCHED_LIB);
}

/// #2242: a stale copy in the tree of an earlier Ruby
/// (`vendor/bundle/ruby/3.2.0` beside the `ruby/3.3.0` the project now
/// installs into), on a scan that is told not to refresh installed gems
/// and so never asks a Ruby which tree is its own. `rm -f <gemspec>
/// <archive> && bundle install` would leave the gem dir there with no
/// gemspec: Bundler installs into the running Ruby's tree. The remedy
/// names the gem dir too, and following it leaves nothing to warn about.
#[tokio::test(flavor = "multi_thread")]
async fn an_unrefreshed_copy_beside_another_rubys_tree_is_removed_with_its_gem_dir() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    // The running Ruby's tree holds the patched gem already.
    let home = project_home(&proj);
    let current = install_real_gem(&home, PATCHED_LIB);
    // The earlier Ruby's tree still holds the upstream install.
    let old_home = home.with_file_name("3.2.0");
    let old = install_real_gem(&old_home, UPSTREAM_LIB);
    let leaf = format!("{DEP}-{DEP_VERSION}");
    let spec = old_home
        .join("specifications")
        .join(format!("{leaf}.gemspec"));
    let archive = old_home.join("cache").join(format!("{leaf}.gem"));

    let uri = server.uri();
    let args = scan_args(&proj, &uri, &["--no-gem-install-refresh"]);
    let (code, _, stderr) = common::run_with_env(&proj, &args, &[]);
    assert_eq!(code, 0, "{stderr}");
    let command = format!(
        "Re-run without `--no-gem-install-refresh`, or run `rm -rf {} {} {} && bundle install`",
        shell_word(&old),
        shell_word(&spec),
        shell_word(&archive)
    );
    assert!(stderr.contains(&command), "{stderr}");
    assert!(!stderr.contains("rm -f "), "{stderr}");
    assert_eq!(installed_lib(&old), UPSTREAM_LIB, "left as it was");

    let args = scan_args(&proj, &uri, &["--json", "--no-gem-install-refresh"]);
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    let stale = stale_warnings(&env);
    assert_eq!(stale.len(), 1, "{env}");
    assert!(
        stale[0].contains(&format!(
            "remove {}, {}, {} and run `bundle install`",
            old.display(),
            spec.display(),
            archive.display()
        )),
        "{stale:?}"
    );

    // The remedy's `rm -rf` (its `bundle install` has nothing to install:
    // the running Ruby's tree is complete).
    std::fs::remove_dir_all(&old).unwrap();
    std::fs::remove_file(&spec).unwrap();
    std::fs::remove_file(&archive).unwrap();
    let args = scan_args(&proj, &uri, &["--no-gem-install-refresh"]);
    let (code, _, stderr) = common::run_with_env(&proj, &args, &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("still unpatched"), "{stderr}");
    assert_eq!(installed_lib(&current), PATCHED_LIB);
}

/// #2219: the machine that did not run the scan. A teammate pulls the
/// hosted `Gemfile` / `Gemfile.lock` onto a checkout whose gems are already
/// installed (or CI restores a `vendor/bundle` cache): Bundler keeps the
/// upstream copy, and standalone `vex` is the one command that notices.
/// Its remedy must be one that works. "Reinstall from the lockfile" does
/// not: `bundle install` changes nothing, and `bundle pristine` on Bundler
/// 2.6+ removes the gems and then fails on the lock's checksum. So `vex`
/// names the scan, and the scan it names, with no `--mode`, replaces the
/// installed copy without touching the committed pair, after which `vex`
/// attests the gem.
#[tokio::test(flavor = "multi_thread")]
async fn standalone_vex_sends_a_stale_hosted_gem_to_the_scan_that_replaces_it() {
    use vex_e2e_common::{assert_attested, assert_not_attested, run_vex, Marker, VexRun};
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let uri = server.uri();
    let tmp = tempfile::tempdir().unwrap();

    // Machine A: scan and commit the pair.
    let a = tmp.path().join("a");
    std::fs::create_dir_all(&a).unwrap();
    write_manifest_pair(&a);
    let (code, _, stderr) = common::run_with_env(&a, &scan_args(&a, &uri, &[]), &[]);
    assert_eq!(code, 0, "{stderr}");

    // Machine B: the same commit over gems installed before it.
    let proj = tmp.path().join("b");
    std::fs::create_dir_all(&proj).unwrap();
    for file in ["Gemfile", "Gemfile.lock"] {
        std::fs::copy(a.join(file), proj.join(file)).unwrap();
    }
    let pair = |proj: &Path| {
        ["Gemfile", "Gemfile.lock"].map(|file| std::fs::read_to_string(proj.join(file)).unwrap())
    };
    let committed = pair(&proj);
    assert!(
        committed[1].contains("/patch-registry/gem/"),
        "the lock pulled onto machine B names the patch registry:\n{}",
        committed[1]
    );
    let home = project_home(&proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);

    let bin = vex_e2e_common::binary();
    let run = |human: bool| VexRun {
        api_url: Some(uri.clone()),
        api_token: Some("fake".into()),
        org: Some(ORG.into()),
        patch_server_url: Some(uri.clone()),
        product: Some("pkg:gem/app@1.0.0".into()),
        human,
        ..VexRun::default()
    };
    let out = run_vex(&bin, &proj, &run(false));
    assert_eq!(out.code, Some(1), "{out}");
    assert_not_attested(&out.envelope, PURL, "not_applied");

    let out = run_vex(&bin, &proj, &run(true));
    assert_eq!(out.code, Some(1), "{out}");
    assert!(
        out.stderr
            .contains("Run `socket-patch scan` to replace the installed copies")
            && out.stderr.contains("`bundle pristine`")
            && out.stderr.contains("--gem-refresh-shared"),
        "the remedy for an installed hosted gem is the scan:\n{}",
        out.stderr
    );
    assert!(
        !out.stderr.contains("Reinstall from the lockfile")
            && !out.stderr.contains("socket-patch apply"),
        "no remedy that leaves or breaks the install:\n{}",
        out.stderr
    );
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "vex writes nothing");

    // The same checkout with an agent-mode patch of another package: a
    // scan with no `--mode` keeps agent mode there and replaces no gem, so
    // the hint names the files to remove, not a scan.
    let mixed = tmp.path().join("mixed");
    std::fs::create_dir_all(&mixed).unwrap();
    for file in ["Gemfile", "Gemfile.lock"] {
        std::fs::copy(a.join(file), mixed.join(file)).unwrap();
    }
    install_real_gem(&project_home(&mixed), UPSTREAM_LIB);
    common::write_minimal_manifest(
        &mixed.join(".socket"),
        "pkg:npm/left-pad@1.3.0",
        "22222222-2222-4222-8222-222222222222",
        &[],
    );
    let out = run_vex(&bin, &mixed, &run(true));
    assert_eq!(out.code, Some(1), "{out}");
    assert!(
        out.stderr
            .contains("Remove each gem's `specifications/<name>-<version>.gemspec`")
            && out.stderr.contains(
                "Other projects may load a gem home outside the project, so for one run \
                 `bundle config set --local path vendor/bundle && bundle install` instead",
            ),
        "a mixed-mode project is told which files to remove:\n{}",
        out.stderr
    );
    assert!(
        !out.stderr.contains("Run `socket-patch scan`")
            && !out.stderr.contains("Reinstall from the lockfile"),
        "no scan that would keep agent mode, and no reinstall:\n{}",
        out.stderr
    );

    // The scan the hint names: no `--mode`, the project's own.
    let args = [
        "scan",
        "--yes",
        "--cwd",
        proj.to_str().expect("utf8 tmp path"),
        "--api-url",
        &uri,
        "--org",
        ORG,
        "--api-token",
        "fake",
    ];
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read(home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"))).unwrap(),
        patched,
        "the archive every reinstall uses is the patched one"
    );
    assert_eq!(pair(&proj), committed, "the committed pair is untouched");

    let out = run_vex(&bin, &proj, &run(false));
    assert_eq!(out.code, Some(0), "{out}");
    assert_attested(
        out.doc(),
        PURL,
        UUID,
        Marker::Redirected,
        &[(GHSA, &["CVE-2026-4444"])],
    );
}

/// The machine's platform in the platform-build arm, and one the lock also
/// names (another machine's).
const PLATFORM: &str = "arm64-darwin";
const OTHER_PLATFORM: &str = "x86_64-linux-gnu";

/// A gem bundler locks as precompiled platform builds, each pinned to its
/// upstream archive: one entry per platform, no ruby-platform one.
fn platform_lock(arm_sha: &str, linux_sha: &str) -> String {
    format!(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    {DEP} ({DEP_VERSION}-{PLATFORM})\n    \
         {DEP} ({DEP_VERSION}-{OTHER_PLATFORM})\n\nPLATFORMS\n  {PLATFORM}\n  {OTHER_PLATFORM}\n\n\
         DEPENDENCIES\n  {DEP} (= {DEP_VERSION})\n\nCHECKSUMS\n  {DEP} ({DEP_VERSION}-{PLATFORM}) \
         sha256={arm_sha}\n  {DEP} ({DEP_VERSION}-{OTHER_PLATFORM}) sha256={linux_sha}\n\n\
         BUNDLED WITH\n  4.0.15\n"
    )
}

/// A gem locked as precompiled platform builds, with a prebuild for every
/// one: the scan moves both lock entries to the patch registry, each
/// pinned to its own prebuild, and the platform copy this machine
/// installed (`gems/<name>-<version>-<platform>`) is replaced with the
/// patched platform gem the registry serves under that name, verified
/// against that platform's sha256 — as is the committed `bundle cache`
/// archive. A platform gem declares no extensions, so nothing is built.
/// The same run's `--vex` attests the gem, a re-scan has nothing left to
/// do, and `rollback` hands back the pre-scan pair byte for byte and puts
/// the installed copy and the archive back on the upstream platform gem.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_replaces_a_stale_platform_install_with_its_prebuild() {
    let server = MockServer::start().await;
    let build = |lib: &str, platform: &str| real_gem_for(lib, platform);
    let (prebuilt, other_prebuilt) = (
        build(PATCHED_LIB, PLATFORM),
        build(PATCHED_LIB, OTHER_PLATFORM),
    );
    let (upstream, other_upstream) = (
        build(UPSTREAM_LIB, PLATFORM),
        build(UPSTREAM_LIB, OTHER_PLATFORM),
    );
    mount_api_with(
        &server,
        None,
        &sha256_of(&real_gem(PATCHED_LIB)),
        &[
            (PLATFORM, sha256_of(&prebuilt)),
            (OTHER_PLATFORM, sha256_of(&other_prebuilt)),
        ],
    )
    .await;
    let leaf = format!("{DEP}-{DEP_VERSION}-{PLATFORM}");
    // The patch registry serves the prebuild under the platform gem's name.
    Mock::given(method("GET"))
        .and(path(format!(
            "/patch-registry/gem/{TOKEN}/{UUID}/gems/{leaf}.gem"
        )))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(prebuilt.clone(), "application/octet-stream"),
        )
        .mount(&server)
        .await;
    // rubygems.org's stand-in: the index lists each build under its own
    // `<version>-<platform>` token.
    Mock::given(method("GET"))
        .and(path(format!("/upstream/info/{DEP}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "---\n{DEP_VERSION} |checksum:{}\n{DEP_VERSION}-{PLATFORM} |checksum:{}\n\
             {DEP_VERSION}-{OTHER_PLATFORM} |checksum:{}\n",
            sha256_of(&real_gem(UPSTREAM_LIB)),
            sha256_of(&upstream),
            sha256_of(&other_upstream),
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/upstream/gems/{leaf}.gem")))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(upstream.clone(), "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let gemfile = format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n");
    let lock = platform_lock(&sha256_of(&upstream), &sha256_of(&other_upstream));
    std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
    std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();
    let home = project_home(&proj);
    let gem_dir = install_real_gem_for(&home, UPSTREAM_LIB, PLATFORM);
    assert!(gem_dir.ends_with(&leaf));
    // A committed `bundle cache` of the upstream platform gem.
    let committed = proj
        .join("vendor")
        .join("cache")
        .join(format!("{leaf}.gem"));
    std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
    std::fs::write(&committed, &upstream).unwrap();

    let vex_path = proj.join("out.vex.json");
    let uri = server.uri();
    let args = scan_args(
        &proj,
        &uri,
        &[
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
    );
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 2, "one pin per locked build: {env}");
    assert!(
        !stdout.contains("redirect_gem_platform_unsupported"),
        "every locked platform has a prebuild: {env}"
    );

    // The lock: both builds under the patch registry, each on its own
    // prebuild's sha256.
    let index = format!("{uri}/patch-registry/gem/{TOKEN}/{UUID}/");
    let hosted_lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    assert!(
        hosted_lock.contains(&format!(
            "GEM\n  remote: {index}\n  specs:\n    {DEP} ({DEP_VERSION}-{PLATFORM})\n    {DEP} \
             ({DEP_VERSION}-{OTHER_PLATFORM})\n\n"
        )),
        "{hosted_lock}"
    );
    assert!(
        hosted_lock.contains(&format!(
            "DEPENDENCIES\n  {DEP} (= {DEP_VERSION})!\n\nCHECKSUMS\n  {DEP} \
             ({DEP_VERSION}-{PLATFORM}) sha256={}\n  {DEP} ({DEP_VERSION}-{OTHER_PLATFORM}) \
             sha256={}\n",
            sha256_of(&prebuilt),
            sha256_of(&other_prebuilt)
        )),
        "{hosted_lock}"
    );

    // The installed platform copy and both archives are the prebuild.
    assert!(
        stale_warnings(&env).is_empty(),
        "nothing is left stale: {env}"
    );
    let notes = warnings_with_code(&env, "redirect_gem_install_refreshed");
    assert_eq!(
        notes.len(),
        2,
        "the install and the committed archive: {env}"
    );
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    assert_eq!(
        std::fs::read(home.join("cache").join(format!("{leaf}.gem"))).unwrap(),
        prebuilt,
        "the archive RubyGems reinstalls from is the prebuild"
    );
    assert_eq!(std::fs::read(&committed).unwrap(), prebuilt);
    assert!(
        !home.join(".socket-patch-refresh").exists(),
        "no stage left"
    );
    let doc = std::fs::read_to_string(&vex_path).expect("VEX written");
    assert!(doc.contains(PURL), "the refreshed copy is attested:\n{doc}");

    // A re-scan: the pair is as the scan wants it, the install is patched.
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(
        stale_warnings(&env).is_empty()
            && warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "a re-scan has nothing to refresh or to warn about: {env}"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        hosted_lock,
        "a re-scan leaves the lock byte-identical"
    );

    // Rollback: every platform entry back upstream, each `CHECKSUMS` entry
    // back on its upstream sha256, the Gemfile as it was.
    let rubygems = format!("{uri}/upstream");
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &[
            "rollback",
            PURL,
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ],
        &[("SOCKET_RUBYGEMS_URL", rubygems.as_str())],
    );
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        lock,
        "rollback restores the lock byte for byte"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        gemfile
    );
    // The lock pins the upstream platform gem again, so what Bundler holds
    // goes back to it too: a patched archive left in its cache dir would
    // fail every install on the restored checksum.
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
    assert_eq!(
        std::fs::read(home.join("cache").join(format!("{leaf}.gem"))).unwrap(),
        upstream
    );
    assert_eq!(std::fs::read(&committed).unwrap(), upstream);
    assert_eq!(
        warnings_with_code(&env, "upstream_gem_install_refreshed").len(),
        2,
        "the install and the committed archive: {env}"
    );
    assert!(
        warnings_with_code(&env, "upstream_gem_stale_cache").is_empty()
            && warnings_with_code(&env, "upstream_gem_stale_install").is_empty(),
        "nothing is left on the patched build: {env}"
    );
}

/// A shared gem home that holds BOTH builds of the gem's version: another
/// project's ruby-platform copy (`gems/<name>-<version>`, patched in place
/// there, its archive pruned) and the platform build this project's lock
/// names. Which copy is this project's is the lock's to say, by leaf:
///
/// * the scan reports the stale PLATFORM build (the one Bundler loads here)
///   and refreshes it on request. Judging the first dir of the version, the
///   ruby-platform one, would call the gem patched and leave the loaded
///   build unpatched and unreported;
/// * `rollback` puts that platform build back on the upstream gem, and
///   neither run judges, reports or replaces the ruby-platform copy the
///   lock does not name.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn stale_guard_follows_the_builds_the_lock_names_in_a_home_with_both() {
    let server = MockServer::start().await;
    let (prebuilt, other_prebuilt) = (
        real_gem_for(PATCHED_LIB, PLATFORM),
        real_gem_for(PATCHED_LIB, OTHER_PLATFORM),
    );
    let (upstream, other_upstream) = (
        real_gem_for(UPSTREAM_LIB, PLATFORM),
        real_gem_for(UPSTREAM_LIB, OTHER_PLATFORM),
    );
    mount_api_with(
        &server,
        None,
        &sha256_of(&real_gem(PATCHED_LIB)),
        &[
            (PLATFORM, sha256_of(&prebuilt)),
            (OTHER_PLATFORM, sha256_of(&other_prebuilt)),
        ],
    )
    .await;
    let leaf = format!("{DEP}-{DEP_VERSION}-{PLATFORM}");
    for (route, body) in [
        (
            format!("/patch-registry/gem/{TOKEN}/{UUID}/gems/{leaf}.gem"),
            prebuilt.clone(),
        ),
        (format!("/upstream/gems/{leaf}.gem"), upstream.clone()),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/octet-stream"))
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!("/upstream/info/{DEP}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "---\n{DEP_VERSION}-{PLATFORM} |checksum:{}\n{DEP_VERSION}-{OTHER_PLATFORM} \
             |checksum:{}\n",
            sha256_of(&upstream),
            sha256_of(&other_upstream),
        )))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let lock = platform_lock(&sha256_of(&upstream), &sha256_of(&other_upstream));
    std::fs::write(
        proj.join("Gemfile"),
        format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n"),
    )
    .unwrap();
    std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();
    // The shared home: the other project's ruby-platform copy first, then
    // this project's platform build beside it.
    let home = tmp.path().join("system-home");
    let bin_dir = tmp.path().join("fake-bin");
    let ruby_dir = stage_system_home_copy(&home, &bin_dir);
    let ruby_archive = home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"));
    std::fs::write(ruby_dir.join("lib").join("stale_probe_gem.rb"), PATCHED_LIB).unwrap();
    std::fs::remove_file(&ruby_archive).unwrap();
    let platform_dir = install_real_gem_for(&home, UPSTREAM_LIB, PLATFORM);
    let path_env = [("PATH", bin_dir.to_str().unwrap())];
    let ruby_copy_untouched = || {
        assert_eq!(
            installed_lib(&ruby_dir),
            PATCHED_LIB,
            "the ruby-platform copy is not this project's"
        );
        assert!(!ruby_archive.exists(), "no archive is added beside it");
    };

    // The scan: the stale copy is the platform build, and a shared home is
    // left alone.
    let uri = server.uri();
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &path_env);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 2, "one pin per locked build: {env}");
    let stale = stale_warnings(&env);
    assert_eq!(stale.len(), 1, "one stale copy, the platform build: {env}");
    assert!(
        stale[0].contains(&format!("install at {}, and", platform_dir.display())),
        "{stale:?}"
    );
    assert_eq!(installed_lib(&platform_dir), UPSTREAM_LIB);
    ruby_copy_untouched();

    // On request the platform build is refreshed; the other copy is not.
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--gem-refresh-shared"]),
        &path_env,
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    let notes = warnings_with_code(&env, "redirect_gem_install_refreshed");
    assert_eq!(notes.len(), 1, "{env}");
    assert!(
        notes[0].contains(&platform_dir.display().to_string()),
        "{notes:?}"
    );
    assert_eq!(installed_lib(&platform_dir), PATCHED_LIB);
    assert_eq!(
        std::fs::read(home.join("cache").join(format!("{leaf}.gem"))).unwrap(),
        prebuilt
    );
    ruby_copy_untouched();

    // Rollback: the platform build goes back to the upstream gem. The
    // ruby-platform copy holds the patch and has no archive, and is still
    // none of this project's builds: it is neither reported nor replaced.
    let rubygems = format!("{uri}/upstream");
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &[
            "rollback",
            PURL,
            "--json",
            "--gem-refresh-shared",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ],
        &[
            ("PATH", bin_dir.to_str().unwrap()),
            ("SOCKET_RUBYGEMS_URL", rubygems.as_str()),
        ],
    );
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        lock,
        "rollback restores the lock byte for byte"
    );
    assert_eq!(installed_lib(&platform_dir), UPSTREAM_LIB);
    assert_eq!(
        std::fs::read(home.join("cache").join(format!("{leaf}.gem"))).unwrap(),
        upstream
    );
    assert_eq!(
        warnings_with_code(&env, "upstream_gem_install_refreshed").len(),
        1,
        "{env}"
    );
    assert!(
        warnings_with_code(&env, "upstream_gem_stale_install").is_empty(),
        "the copy the lock does not name is not reported: {env}"
    );
    ruby_copy_untouched();
}

/// The registry routes of the `ruby`-only lock arms: the patch registry
/// serves the patched platform gem `prebuilt` under the platform gem's
/// name, and rubygems.org's stand-in lists and serves the upstream one.
async fn serve_platform_gem_for_a_ruby_lock(
    server: &MockServer,
    platform: &str,
    prebuilt: &[u8],
    upstream: &[u8],
) {
    serve_platform_builds(server, &[(platform, prebuilt, upstream)]).await;
}

async fn serve_platform_builds(server: &MockServer, builds: &[(&str, &[u8], &[u8])]) {
    let mut index = format!(
        "---\n{DEP_VERSION} |checksum:{}\n",
        sha256_of(&real_gem(UPSTREAM_LIB))
    );
    for &(platform, prebuilt, upstream) in builds {
        let leaf = format!("{DEP}-{DEP_VERSION}-{platform}");
        for (route, body) in [
            (
                format!("/patch-registry/gem/{TOKEN}/{UUID}/gems/{leaf}.gem"),
                prebuilt.to_vec(),
            ),
            (format!("/upstream/gems/{leaf}.gem"), upstream.to_vec()),
        ] {
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(
                    ResponseTemplate::new(200).set_body_raw(body, "application/octet-stream"),
                )
                .mount(server)
                .await;
        }
        index.push_str(&format!(
            "{DEP_VERSION}-{platform} |checksum:{}\n",
            sha256_of(upstream)
        ));
    }
    Mock::given(method("GET"))
        .and(path(format!("/upstream/info/{DEP}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(index))
        .mount(server)
        .await;
}

/// #2619: a lock that names only the `ruby` platform (`nokogiri (1.18.10)`
/// under `PLATFORMS ruby`). Bundler still installs the machine's
/// precompiled platform gem for that entry, as
/// `gems/<name>-<version>-<platform>`, a directory the lock never names,
/// and loads it. That copy is the project's:
///
/// * the scan replaces it with the patched platform gem the patch registry
///   lists and serves, verified against the sha256 that registry lists for
///   it, and a re-scan has nothing left to do;
/// * `rollback` puts it back on the upstream platform gem, verified
///   against the sha256 rubygems.org lists.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_follows_the_platform_copy_of_a_ruby_only_lock_entry() {
    check_unlisted_prebuild(PLATFORM, PLATFORM, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rollback_reports_a_cached_prebuild_outside_the_lock_without_replacing_it() {
    check_unlisted_prebuild(PLATFORM, PLATFORM, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn implicit_linux_prebuild_uses_the_registry_spelling_for_both_downloads() {
    check_unlisted_prebuild("x86_64-linux-gnu", "x86_64-linux", false).await;
    check_unlisted_prebuild("x86_64-linux", "x86_64-linux-gnu", false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn both_linux_spellings_use_the_installed_archives_build() {
    check_platform_archives(
        "x86_64-linux-gnu",
        "x86_64-linux",
        false,
        Some("x86_64-linux"),
    )
    .await;
}

async fn check_unlisted_prebuild(registry: &str, installed: &str, cache_patched: bool) {
    check_platform_archives(registry, installed, cache_patched, None).await;
}

async fn check_platform_archives(
    registry: &str,
    installed: &str,
    cache_patched: bool,
    other: Option<&str>,
) {
    let server = MockServer::start().await;
    let prebuilt = real_gem_for(PATCHED_LIB, registry);
    let upstream = real_gem_for(UPSTREAM_LIB, registry);
    let mut builds = vec![(registry, prebuilt.as_slice(), upstream.as_slice())];
    let extra = other.map(|platform| {
        (
            platform,
            real_gem_for(PATCHED_LIB, platform),
            real_gem_for(UPSTREAM_LIB, platform),
        )
    });
    if let Some((platform, patch, original)) = &extra {
        assert_ne!(sha256_of(patch), sha256_of(&prebuilt));
        assert_ne!(sha256_of(original), sha256_of(&upstream));
        builds.push((*platform, patch, original));
    }
    let grants: Vec<_> = builds
        .iter()
        .map(|(platform, patch, _)| (*platform, sha256_of(patch)))
        .collect();
    mount_api_with(&server, None, &sha256_of(&real_gem(PATCHED_LIB)), &grants).await;
    serve_platform_builds(&server, &builds).await;

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    let home = project_home(&proj);
    let leaf = format!("{DEP}-{DEP_VERSION}-{installed}");
    let gem_dir = install_real_gem_for(&home, UPSTREAM_LIB, installed);
    let archive = home.join("cache").join(format!("{leaf}.gem"));
    // A RubyGems version may spell the installed directory differently
    // from the registry. Its cached archive still has the registry bytes.
    std::fs::write(&archive, &upstream).unwrap();
    // An unlisted project archive is advisory only. Scan and rollback
    // replace the installed copy and leave this archive untouched.
    let committed = proj
        .join("vendor")
        .join("cache")
        .join(format!("{leaf}.gem"));
    std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
    std::fs::write(&committed, &upstream).unwrap();

    let vex_path = proj.join("out.vex.json");
    let uri = server.uri();
    let args = scan_args(
        &proj,
        &uri,
        &[
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
    );
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 1, "the lock names one build: {env}");
    assert!(
        stale_warnings(&env).is_empty(),
        "nothing is left stale: {env}"
    );
    let notes = warnings_with_code(&env, "redirect_gem_install_refreshed");
    assert_eq!(notes.len(), 1, "the installed copy: {env}");
    assert!(
        notes[0].contains(&gem_dir.display().to_string()),
        "{notes:?}"
    );
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    assert_eq!(
        std::fs::read(&archive).unwrap(),
        prebuilt,
        "the archive RubyGems reinstalls from is the patched platform gem"
    );
    assert_eq!(std::fs::read(&committed).unwrap(), upstream);
    let doc = std::fs::read_to_string(&vex_path).expect("VEX written");
    assert!(doc.contains(PURL), "the refreshed copy is attested:\n{doc}");

    // A re-scan: the copy is the patched platform gem, by the sha256 the
    // registry lists for it.
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(
        stale_warnings(&env).is_empty()
            && warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "a re-scan has nothing to refresh or to warn about: {env}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), prebuilt);

    if other.is_some() {
        // A different platform cannot prove a Linux GNU alias. The
        // installed gemspec check must still refuse the replacement.
        let tampered = real_gem_for(PATCHED_LIB, "x86_64-linux-musl");
        std::fs::write(&archive, &tampered).unwrap();
        let (code, stdout, stderr) = hosted_scan_json(&proj, &uri);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{env}\n{stderr}");
        assert!(!stale_warnings(&env).is_empty(), "{env}");
        assert!(warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty());
        assert_eq!(std::fs::read(&archive).unwrap(), tampered);
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
        std::fs::write(&archive, &prebuilt).unwrap();
    }

    if cache_patched {
        // A subsequent `bundle cache` can copy the patched archive here.
        std::fs::write(&committed, &prebuilt).unwrap();
    }
    let rubygems = format!("{uri}/upstream");
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &[
            "rollback",
            PURL,
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ],
        &[("SOCKET_RUBYGEMS_URL", rubygems.as_str())],
    );
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        lock,
        "rollback restores the lock byte for byte"
    );
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
    assert_eq!(std::fs::read(&archive).unwrap(), upstream);
    let listed = warnings_with_code(&env, "upstream_gem_stale_cache");
    if cache_patched {
        assert_eq!(std::fs::read(&committed).unwrap(), prebuilt);
        assert_eq!(listed.len(), 1, "{env}");
        assert!(
            listed[0].contains(&leaf) && listed[0].contains("bundle cache"),
            "{env}"
        );
    } else {
        assert_eq!(std::fs::read(&committed).unwrap(), upstream);
        assert!(listed.is_empty(), "{env}");
    }
    assert_eq!(
        warnings_with_code(&env, "upstream_gem_install_refreshed").len(),
        1,
        "the installed copy: {env}"
    );
    assert!(
        warnings_with_code(&env, "upstream_gem_stale_install").is_empty(),
        "nothing is left on the patched build: {env}"
    );

    if let Some((platform, patch, original)) = extra {
        // A second active home uses the same directory spelling for the
        // other build. Each refresh must still fetch its own archive.
        let second = home.with_file_name("3.4.0");
        let dir = install_real_gem_for(&second, UPSTREAM_LIB, platform);
        let cached = second.join("cache").join(format!("{leaf}.gem"));
        assert_eq!(std::fs::read(&cached).unwrap(), original);
        let (code, stdout, stderr) = hosted_scan_json(&proj, &uri);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{env}\n{stderr}");
        assert!(stale_warnings(&env).is_empty(), "{env}");
        assert_eq!(installed_lib(&dir), PATCHED_LIB);
        assert_eq!(std::fs::read(&cached).unwrap(), patch);
        assert_eq!(std::fs::read(&archive).unwrap(), prebuilt);
    }
}

/// A setting becomes dynamic after the scan. Unwinding the pin must
/// report the possibly active prebuild without replacing it.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_reports_a_prebuild_when_the_platform_choice_became_uncertain() {
    let server = MockServer::start().await;
    let patched = real_gem_for(PATCHED_LIB, PLATFORM);
    let upstream = real_gem_for(UPSTREAM_LIB, PLATFORM);
    mount_api_with(
        &server,
        None,
        &sha256_of(&real_gem(PATCHED_LIB)),
        &[(PLATFORM, sha256_of(&patched))],
    )
    .await;
    serve_platform_gem_for_a_ruby_lock(&server, PLATFORM, &patched, &upstream).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path();
    write_manifest_pair(proj);
    let dir = install_real_gem_for(&project_home(proj), UPSTREAM_LIB, PLATFORM);
    let uri = server.uri();
    let (code, stdout, stderr) = hosted_scan_json(proj, &uri);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(installed_lib(&dir), PATCHED_LIB);

    let file = proj.join("Gemfile");
    let current = std::fs::read_to_string(&file).unwrap();
    std::fs::write(
        &file,
        format!("{current}\neval_gemfile File.join(__dir__, 'options.rb')\n"),
    )
    .unwrap();
    std::fs::write(proj.join("options.rb"), "# computed include\n").unwrap();
    let rubygems = format!("{uri}/upstream");
    let (code, stdout, stderr) = common::run_with_env(
        proj,
        &["rollback", PURL, "--json", "--patch-server-url", &uri],
        &[("SOCKET_RUBYGEMS_URL", &rubygems)],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert!(!std::fs::read_to_string(proj.join("Gemfile.lock"))
        .unwrap()
        .contains(UUID));
    assert_eq!(installed_lib(&dir), PATCHED_LIB);
    let warnings = warnings_with_code(&env, "upstream_gem_stale_install");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains(DEP) && w.contains("prebuild")),
        "{env}"
    );
    assert!(warnings_with_code(&env, "upstream_gem_install_refreshed").is_empty());
    assert!(!warnings_with_code(&env, "reinstall_required").is_empty());
}

/// A project that forces the ruby platform (`force_ruby_platform`, here in
/// the environment; the same lock) loads the ruby-platform gem. A platform
/// copy in the gem home is then not one Bundler loads for it: the scan
/// neither reports nor replaces it, as before #2619.
#[tokio::test(flavor = "multi_thread")]
async fn a_platform_copy_under_force_ruby_platform_is_not_judged() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    let prebuilt = real_gem_for(PATCHED_LIB, PLATFORM);
    let upstream = real_gem_for(UPSTREAM_LIB, PLATFORM);
    mount_api_with(
        &server,
        None,
        &sha256_of(&patched),
        &[(PLATFORM, sha256_of(&prebuilt))],
    )
    .await;
    serve_platform_gem_for_a_ruby_lock(&server, PLATFORM, &prebuilt, &upstream).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    install_real_gem(&home, PATCHED_LIB);
    let platform_dir = install_real_gem_for(&home, UPSTREAM_LIB, PLATFORM);

    let uri = server.uri();
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json"]),
        &[("BUNDLE_FORCE_RUBY_PLATFORM", "true")],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(
        stale_warnings(&env).is_empty()
            && warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "the platform copy is not this project's: {env}"
    );
    assert_eq!(installed_lib(&platform_dir), UPSTREAM_LIB);

    // A concrete platform has the same effect without the force setting.
    // Bundler takes the exact ruby build named in the lock.
    let path = proj.join("Gemfile.lock");
    let lock = std::fs::read_to_string(&path).unwrap();
    let specific = lock.replace(
        "PLATFORMS\n  ruby",
        &format!("PLATFORMS\n  {PLATFORM}\n  ruby"),
    );
    assert_ne!(specific, lock);
    std::fs::write(&path, specific).unwrap();
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--gem-refresh-shared"]),
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert!(
        warnings_with_code(&env, "redirect_gem_install_unverified").is_empty(),
        "{env}"
    );
    assert!(
        warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "{env}"
    );
    assert_eq!(installed_lib(&platform_dir), UPSTREAM_LIB);
}

/// A comment cannot hide an active prebuild. Only a definite true
/// excludes it. A conditional declaration reports the uncertainty and
/// leaves the copy in place because it could belong to another project.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_certain_force_ruby_platform_hides_the_platform_copy() {
    let declared = |tail: &str| {
        format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"{tail}\n")
    };
    for (gemfile, forced) in [
        (
            format!("# force_ruby_platform\n{}", declared("")),
            Some(false),
        ),
        (
            declared(", force_ruby_platform: true if ENV[\"MUSL\"]"),
            None,
        ),
        (declared(", force_ruby_platform: true"), Some(true)),
    ] {
        let server = MockServer::start().await;
        let patched = real_gem(PATCHED_LIB);
        let prebuilt = real_gem_for(PATCHED_LIB, PLATFORM);
        let upstream = real_gem_for(UPSTREAM_LIB, PLATFORM);
        mount_api_with(
            &server,
            None,
            &sha256_of(&patched),
            &[(PLATFORM, sha256_of(&prebuilt))],
        )
        .await;
        serve_platform_gem_for_a_ruby_lock(&server, PLATFORM, &prebuilt, &upstream).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
        let home = project_home(&proj);
        install_real_gem(&home, PATCHED_LIB);
        let platform_dir = install_real_gem_for(&home, UPSTREAM_LIB, PLATFORM);

        let uri = server.uri();
        let (_, stdout, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(hosted_pinned(&env), 1, "{gemfile}\n{env}\n{stderr}");
        assert!(stale_warnings(&env).is_empty(), "{gemfile}\n{env}");
        let refreshed = warnings_with_code(&env, "redirect_gem_install_refreshed");
        let unclear = warnings_with_code(&env, "redirect_gem_install_unverified");
        assert_eq!(
            unclear.len(),
            usize::from(forced.is_none()),
            "{gemfile}\n{env}"
        );
        if forced == Some(false) {
            assert_eq!(refreshed.len(), 1, "{gemfile}\n{env}");
            assert_eq!(installed_lib(&platform_dir), PATCHED_LIB, "{gemfile}");
        } else {
            assert!(refreshed.is_empty(), "{gemfile}\n{env}");
            assert_eq!(installed_lib(&platform_dir), UPSTREAM_LIB, "{gemfile}");
        }
    }
}

/// #2619 in a gem home other projects share: the platform copy Bundler
/// loads for the `ruby`-only lock entry is reported and left alone, like
/// any stale copy there, and replaced on request (`--gem-refresh-shared`).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_shared_platform_copy_of_a_ruby_only_lock_entry_is_left_alone_unless_asked() {
    let server = MockServer::start().await;
    let prebuilt = real_gem_for(PATCHED_LIB, PLATFORM);
    let upstream = real_gem_for(UPSTREAM_LIB, PLATFORM);
    mount_api_with(
        &server,
        None,
        &sha256_of(&real_gem(PATCHED_LIB)),
        &[(PLATFORM, sha256_of(&prebuilt))],
    )
    .await;
    serve_platform_gem_for_a_ruby_lock(&server, PLATFORM, &prebuilt, &upstream).await;

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    // The shared home holds the platform build alone.
    let home = tmp.path().join("system-home");
    let bin_dir = tmp.path().join("fake-bin");
    let ruby_dir = stage_system_home_copy(&home, &bin_dir);
    std::fs::remove_dir_all(&ruby_dir).unwrap();
    for stale in [
        home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem")),
        home.join("specifications")
            .join(format!("{DEP}-{DEP_VERSION}.gemspec")),
    ] {
        std::fs::remove_file(stale).unwrap();
    }
    let platform_dir = install_real_gem_for(&home, UPSTREAM_LIB, PLATFORM);
    let path_env = [("PATH", bin_dir.to_str().unwrap())];

    let uri = server.uri();
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &path_env);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    let stale = stale_warnings(&env);
    assert_eq!(stale.len(), 1, "the platform copy is reported: {env}");
    assert!(
        stale[0].contains(&format!("install at {}, and", platform_dir.display())),
        "{stale:?}"
    );
    assert_eq!(installed_lib(&platform_dir), UPSTREAM_LIB, "left alone");

    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--gem-refresh-shared"]),
        &path_env,
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert_eq!(installed_lib(&platform_dir), PATCHED_LIB);
}

/// A platform dir with no gemspec beside the installed ruby-platform gem
/// is a leftover nothing loads (what the stale-install remedy leaves of a
/// precompiled build once the project installs the ruby gem, #2087). It is
/// not one of the project's builds: with the ruby gem patched, the scan
/// neither reports nor touches it.
#[tokio::test(flavor = "multi_thread")]
async fn a_leftover_platform_dir_of_a_ruby_only_lock_entry_is_not_judged() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    let prebuilt = real_gem_for(PATCHED_LIB, PLATFORM);
    mount_api_with(
        &server,
        None,
        &sha256_of(&patched),
        &[(PLATFORM, sha256_of(&prebuilt))],
    )
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    install_real_gem(&home, PATCHED_LIB);
    let leaf = format!("{DEP}-{DEP_VERSION}-{PLATFORM}");
    let leftover = install_real_gem_for(&home, UPSTREAM_LIB, PLATFORM);
    for removed in [
        home.join("cache").join(format!("{leaf}.gem")),
        home.join("specifications").join(format!("{leaf}.gemspec")),
    ] {
        std::fs::remove_file(removed).unwrap();
    }

    let uri = server.uri();
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(
        stale_warnings(&env).is_empty()
            && warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "the leftover is neither reported nor replaced: {env}"
    );
    assert_eq!(installed_lib(&leftover), UPSTREAM_LIB);
}

/// The platform gem is an active build, even when a patched ruby build
/// is installed beside it. Trusting the record cannot hide known staleness.
#[tokio::test(flavor = "multi_thread")]
async fn stale_platform_prevents_attestation_beside_a_patched_ruby_copy() {
    let server = MockServer::start().await;
    let prebuilt = real_gem_for(PATCHED_LIB, PLATFORM);
    let upstream = real_gem_for(UPSTREAM_LIB, PLATFORM);
    mount_api_with(
        &server,
        None,
        &sha256_of(&real_gem(PATCHED_LIB)),
        &[(PLATFORM, sha256_of(&prebuilt))],
    )
    .await;
    serve_platform_gem_for_a_ruby_lock(&server, PLATFORM, &prebuilt, &upstream).await;
    let uri = server.uri();
    for no_verify in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let home = project_home(&proj);
        install_real_gem(&home, PATCHED_LIB);
        let gem_dir = install_real_gem_for(&home, UPSTREAM_LIB, PLATFORM);
        let vex_path = proj.join("out.vex.json");
        let mut args = scan_args(
            &proj,
            &uri,
            &[
                "--json",
                "--vex",
                vex_path.to_str().unwrap(),
                "--vex-product",
                "pkg:gem/app@1.0.0",
            ],
        );
        args.extend(["--patch-server-url", uri.as_str()]);
        if no_verify {
            args.push("--vex-no-verify");
        }
        args.push("--no-gem-install-refresh");
        let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(hosted_pinned(&env), 1, "{env}\n{stderr}");
        assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
        assert_eq!(stale_warnings(&env).len(), 1, "{env}");
        assert!(
            warnings_with_code(&env, "vex_omitted")
                .iter()
                .any(|message| message.contains("stale_install")),
            "{env}"
        );
        assert_ne!(code, 0, "{env}");
        assert!(!vex_path.exists());
        // A refresh fixes the active copy. With the same lock and patch,
        // the scan can now attest the release.
        args.pop();
        let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
        assert_eq!(code, 0, "{stdout}\n{stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
        assert!(std::fs::read_to_string(&vex_path).unwrap().contains(PURL));
    }
}

/// #2619, where the copy cannot be replaced: the patch registry neither
/// lists nor serves a gem for the platform copy Bundler installed for the
/// `ruby`-only lock entry. The scan leaves the copy as it is and says so
/// (`redirect_gem_stale_install`, naming the platform gem's files), and the
/// same run's `--vex` does not attest the gem.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreplaced_platform_copy_of_a_ruby_only_lock_entry_is_warned_about() {
    let server = MockServer::start().await;
    mount_api_for(&server, None, &sha256_of(&real_gem(PATCHED_LIB))).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let leaf = format!("{DEP}-{DEP_VERSION}-{PLATFORM}");
    let gem_dir = install_real_gem_for(&home, UPSTREAM_LIB, PLATFORM);
    let archive = home.join("cache").join(format!("{leaf}.gem"));
    let archive_before = std::fs::read(&archive).unwrap();

    let vex_path = proj.join("out.vex.json");
    let uri = server.uri();
    let args = scan_args(
        &proj,
        &uri,
        &[
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
    );
    let (_, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(hosted_pinned(&env), 1, "{env}\nstderr:\n{stderr}");
    let stale = stale_warnings(&env);
    assert_eq!(stale.len(), 1, "the platform copy is reported: {env}");
    for named in [
        gem_dir.display().to_string(),
        archive.display().to_string(),
        home.join("specifications")
            .join(format!("{leaf}.gemspec"))
            .display()
            .to_string(),
    ] {
        assert!(stale[0].contains(&named), "{named} in {stale:?}");
    }
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "nothing was changed");
    assert_eq!(std::fs::read(&archive).unwrap(), archive_before);
    let attested = std::fs::read_to_string(&vex_path).unwrap_or_default();
    assert!(
        !attested.contains(PURL),
        "a gem whose loaded copy is unpatched is not attested:\n{attested}"
    );
}

/// A fresh checkout: nothing is installed, and the lock names the gem only
/// as platform builds. The hosted scan reads the gem from the lock alone
/// and pins every build to its own patch, through the registry of the
/// patch they were built from. With no patch for one locked platform it
/// pins nothing, says which, and leaves both files as they were.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_scan_pins_platform_builds_from_the_lock_alone() {
    let ruby_sha = sha256_of(&real_gem(PATCHED_LIB));
    let (arm_sha, linux_sha) = (
        sha256_of(&real_gem_for(PATCHED_LIB, PLATFORM)),
        sha256_of(&real_gem_for(PATCHED_LIB, OTHER_PLATFORM)),
    );
    for complete in [true, false] {
        let server = MockServer::start().await;
        let mut prebuilds = vec![(PLATFORM, arm_sha.clone())];
        if complete {
            prebuilds.push((OTHER_PLATFORM, linux_sha.clone()));
        }
        mount_api_with(&server, None, &ruby_sha, &prebuilds).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let gemfile =
            format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n");
        let lock = platform_lock(&"1".repeat(64), &"2".repeat(64));
        std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
        std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();

        let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
        let after = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        let skipped = warnings_with_code(&env, "redirect_gem_platform_unsupported");
        if complete {
            // One pin per locked build, each by the patch of that build.
            let mut pinned: Vec<(String, String)> = env["events"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|e| e["details"]["mode"] == "hosted" && e["action"] == "applied")
                .map(|e| {
                    let field = |key: &str| e[key].as_str().unwrap_or_default().to_string();
                    (field("purl"), field("uuid"))
                })
                .collect();
            pinned.sort();
            let mut expected: Vec<(String, String)> = [PLATFORM, OTHER_PLATFORM]
                .iter()
                .map(|p| (platform_purl(p), platform_patch_uuid(UUID, p)))
                .collect();
            expected.sort();
            assert_eq!(pinned, expected, "{env}");
            assert_eq!(env["summary"]["applied"], 2, "one per locked build: {env}");
            assert!(skipped.is_empty(), "{env}");
            assert!(
                after.contains(&format!(
                    "/patch-registry/gem/{TOKEN}/{UUID}/\n  specs:\n    {DEP} \
                     ({DEP_VERSION}-{PLATFORM})\n    {DEP} ({DEP_VERSION}-{OTHER_PLATFORM})\n"
                )),
                "{after}"
            );
            assert!(
                after.contains(&format!(
                    "  {DEP} ({DEP_VERSION}-{PLATFORM}) sha256={arm_sha}\n  {DEP} \
                     ({DEP_VERSION}-{OTHER_PLATFORM}) sha256={linux_sha}\n"
                )),
                "{after}"
            );
            assert!(
                stale_warnings(&env).is_empty(),
                "nothing is installed: {env}"
            );
        } else {
            assert_eq!(hosted_pinned(&env), 0, "{env}");
            let [detail] = skipped.as_slice() else {
                panic!("one platform skip: {env}");
            };
            assert!(
                detail.contains(&format!(
                    "no patch is available for `{DEP} ({DEP_VERSION}-{OTHER_PLATFORM})` (one \
                     is available for `{DEP} ({DEP_VERSION}-{PLATFORM})`)"
                )),
                "{detail}"
            );
            assert_eq!(after, lock, "the lock is untouched");
            assert_eq!(
                std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
                gemfile,
                "the Gemfile is untouched"
            );
        }
    }
}

/// A locked platform whose patch cannot be used: its package reference
/// says the patched gem is still being built, or that the patch was
/// withdrawn. The gem is skipped whole and neither file changes. The
/// warning names the build with no patch, and that patch's own event says
/// what its reference answered.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_scan_skips_a_gem_whose_platform_patch_is_not_usable() {
    let ruby_sha = sha256_of(&real_gem(PATCHED_LIB));
    let builds = [
        (PLATFORM, sha256_of(&real_gem_for(PATCHED_LIB, PLATFORM))),
        (
            OTHER_PLATFORM,
            sha256_of(&real_gem_for(PATCHED_LIB, OTHER_PLATFORM)),
        ),
    ];
    for status in ["pending_build", "withdrawn"] {
        let server = MockServer::start().await;
        mount_fix_api(
            &server,
            UUID,
            PATCHED_LIB,
            None,
            &ruby_sha,
            &builds,
            &[(OTHER_PLATFORM, status)],
        )
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let gemfile =
            format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n");
        let lock = platform_lock(&"1".repeat(64), &"2".repeat(64));
        std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
        std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();

        let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{status}: {env}\nstderr:\n{stderr}");
        assert_eq!(hosted_pinned(&env), 0, "{status}: {env}");
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
            lock,
            "{status}: the lock is untouched"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            gemfile,
            "{status}: the Gemfile is untouched"
        );
        let skipped = warnings_with_code(&env, "redirect_gem_platform_unsupported");
        let [detail] = skipped.as_slice() else {
            panic!("{status}: one platform skip: {env}");
        };
        assert!(
            detail.contains(&format!(
                "no patch is available for `{DEP} ({DEP_VERSION}-{OTHER_PLATFORM})` (one is \
                 available for `{DEP} ({DEP_VERSION}-{PLATFORM})`)"
            )),
            "{status}: {detail}"
        );
        // The patch that could not be used is accounted for by itself.
        let own: Vec<&serde_json::Value> = env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["uuid"] == platform_patch_uuid(UUID, OTHER_PLATFORM).as_str())
            .collect();
        let [event] = own.as_slice() else {
            panic!("{status}: one event for the unusable patch: {env}");
        };
        assert_eq!(event["action"], "skipped", "{status}: {event}");
        assert_eq!(
            event["purl"],
            platform_purl(OTHER_PLATFORM).as_str(),
            "{status}: {event}"
        );
        assert_eq!(event["errorCode"], status, "{status}: {event}");
    }
}

/// `get --mode hosted` of a gem locked as platform builds takes the whole
/// fix: asked for the fix's source patch, for one platform's patch or for
/// the package, the run pins every locked build to its own patch, through
/// the source patch's registry.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_get_takes_every_locked_build_of_the_fix() {
    let ruby_sha = sha256_of(&real_gem(PATCHED_LIB));
    let builds = [
        (PLATFORM, sha256_of(&real_gem_for(PATCHED_LIB, PLATFORM))),
        (
            OTHER_PLATFORM,
            sha256_of(&real_gem_for(PATCHED_LIB, OTHER_PLATFORM)),
        ),
    ];
    for asked in [
        UUID.to_string(),
        platform_patch_uuid(UUID, PLATFORM),
        PURL.to_string(),
    ] {
        let server = MockServer::start().await;
        mount_api_with(&server, None, &ruby_sha, &builds).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(
            proj.join("Gemfile"),
            format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n"),
        )
        .unwrap();
        std::fs::write(
            proj.join("Gemfile.lock"),
            platform_lock(&"1".repeat(64), &"2".repeat(64)),
        )
        .unwrap();
        let uri = server.uri();
        let (code, stdout, stderr) = common::run_with_env(
            &proj,
            &[
                "get",
                asked.as_str(),
                "--mode",
                "hosted",
                "--json",
                "--yes",
                "--cwd",
                proj.to_str().unwrap(),
                "--api-url",
                uri.as_str(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ],
            &[],
        );
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{asked}: {env}\nstderr:\n{stderr}");
        let mut pinned: Vec<(String, String)> = env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["details"]["mode"] == "hosted" && e["action"] == "applied")
            .map(|e| {
                let field = |key: &str| e[key].as_str().unwrap_or_default().to_string();
                (field("purl"), field("uuid"))
            })
            .collect();
        pinned.sort();
        let mut expected: Vec<(String, String)> = [PLATFORM, OTHER_PLATFORM]
            .iter()
            .map(|p| (platform_purl(p), platform_patch_uuid(UUID, p)))
            .collect();
        expected.sort();
        assert_eq!(pinned, expected, "{asked}: {env}");
        let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        assert!(
            lock.contains(&format!(
                "/patch-registry/gem/{TOKEN}/{UUID}/\n  specs:\n    {DEP} \
                 ({DEP_VERSION}-{PLATFORM})\n    {DEP} ({DEP_VERSION}-{OTHER_PLATFORM})\n"
            )),
            "{asked}: both builds sit under the source patch's registry:\n{lock}"
        );
        assert!(
            warnings_with_code(&env, "redirect_gem_platform_unsupported").is_empty(),
            "{asked}: {env}"
        );
    }
}

/// `get` in hosted mode settles a platform-locked gem's fix BEFORE it says
/// anything of its selection. Two fixes cover every locked build, and the
/// per-purl ranking takes fix A for the ruby gem and one platform and fix
/// B for the other platform (its patch there is the newer one). The run
/// uses fix A for every build, so:
///
/// * the `Selected:` echo lists fix A's patch of that platform, the UUID
///   the run pins, not the ranking's;
/// * the merged-patch note is computed from that selection: every build
///   is on fix A, so the gem waits for what fix B fixes. Computed from the
///   ranking's mix it would find nothing every build leaves, and say
///   nothing.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_get_echoes_and_judges_the_settled_selection() {
    const UUID_B: &str = "9b0c1d2e-3f4a-4b5c-8d6e-8f9a0b1c2d3e";
    const FIXED_BY_A: &str = "GHSA-aaaa-aaaa-aaaa";
    const FIXED_BY_B: &str = "GHSA-bbbb-bbbb-bbbb";
    let server = MockServer::start().await;
    let sha_of = |platform: Option<&str>| match platform {
        Some(platform) => sha256_of(&real_gem_for(PATCHED_LIB, platform)),
        None => sha256_of(&real_gem(PATCHED_LIB)),
    };
    // Each fix: its source patch and a patch per platform gem, with the
    // date that ranks it within its purl (the newer one wins).
    let fixes = [
        (
            UUID,
            FIXED_BY_A,
            [
                (None, "2026-03-01T00:00:00Z"),
                (Some(PLATFORM), "2026-03-01T00:00:00Z"),
                (Some(OTHER_PLATFORM), "2026-01-01T00:00:00Z"),
            ],
        ),
        (
            UUID_B,
            FIXED_BY_B,
            [
                (None, "2026-02-01T00:00:00Z"),
                (Some(PLATFORM), "2026-02-01T00:00:00Z"),
                (Some(OTHER_PLATFORM), "2026-04-01T00:00:00Z"),
            ],
        ),
    ];
    let uuid_of = |fix: &str, platform: Option<&str>| match platform {
        Some(platform) => platform_patch_uuid(fix, platform),
        None => fix.to_string(),
    };
    let mut found = Vec::new();
    let mut results = serde_json::Map::new();
    for (fix, advisory, gems) in &fixes {
        let mut listed = String::from("---\n");
        for (platform, published) in gems {
            let uuid = uuid_of(fix, *platform);
            let (purl, token) = match platform {
                Some(platform) => (platform_purl(platform), format!("{DEP_VERSION}-{platform}")),
                None => (PURL.to_string(), DEP_VERSION.to_string()),
            };
            let sha = sha_of(*platform);
            listed.push_str(&format!("{token} |checksum:{sha}\n"));
            found.push(serde_json::json!({
                "uuid": uuid, "purl": purl, "publishedAt": published,
                "description": "x", "license": "MIT", "tier": "free",
                "vulnerabilities": { *advisory: {
                    "cves": [], "summary": "s", "severity": "critical", "description": "d"
                }}
            }));
            let url = format!(
                "{}/patch/gem/{DEP}/{DEP_VERSION}/{TOKEN}/{uuid}/{DEP}-{token}.gem",
                server.uri()
            );
            results.insert(
                uuid.clone(),
                serde_json::json!({
                    "status": "granted",
                    "url": url,
                    "purl": purl,
                    "rebuiltFromUuid": platform.map(|_| *fix),
                    "artifacts": [{
                        "kind": "tarball", "url": url, "integrity": { "sha256": sha }
                    }],
                    "registryOverride": {
                        "kind": "rubygems-compact-index",
                        "indexUrl": format!(
                            "{}/patch-registry/gem/{TOKEN}/{uuid}/",
                            server.uri()
                        ),
                        "identifiers": {
                            "name": DEP, "version": DEP_VERSION, "gemChecksumSha256": sha,
                        },
                    }
                }),
            );
        }
        // Every registry of a fix lists every gem of it.
        for (platform, _) in gems {
            let uuid = uuid_of(fix, *platform);
            Mock::given(method("GET"))
                .and(path(format!(
                    "/patch-registry/gem/{TOKEN}/{uuid}/info/{DEP}"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_string(listed.clone()))
                .mount(&server)
                .await;
        }
    }
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": found,
            "canAccessPaidPatches": false,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let asked: serde_json::Map<String, serde_json::Value> = body["uuids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|uuid| uuid.as_str())
                .filter_map(|uuid| Some((uuid.to_string(), results.get(uuid)?.clone())))
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": asked }))
        })
        .mount(&server)
        .await;

    let (a_arm, a_linux, b_linux) = (
        uuid_of(UUID, Some(PLATFORM)),
        uuid_of(UUID, Some(OTHER_PLATFORM)),
        uuid_of(UUID_B, Some(OTHER_PLATFORM)),
    );
    let uri = server.uri();
    let get = |json: bool| {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(
            proj.join("Gemfile"),
            format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n"),
        )
        .unwrap();
        std::fs::write(
            proj.join("Gemfile.lock"),
            platform_lock(&"1".repeat(64), &"2".repeat(64)),
        )
        .unwrap();
        let mut args = vec!["get", PURL, "--mode", "hosted", "--yes"];
        if json {
            args.push("--json");
        }
        let cwd = proj.to_str().unwrap().to_string();
        args.extend([
            "--cwd",
            cwd.as_str(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ]);
        let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
        let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        (code, stdout, stderr, lock)
    };

    // Human mode: the echo, and the note under it.
    let (code, stdout, stderr, lock) = get(false);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let echo = stdout
        .split_once("Selected:\n")
        .and_then(|(_, rest)| rest.split_once("\n\n"))
        .map(|(echo, _)| echo)
        .unwrap_or_else(|| panic!("a `Selected:` block:\n{stdout}"));
    // The echo shows each patch by the first group of its uuid, which is
    // its fix's here: three lines of fix A, none of fix B (the ranking's
    // pick for the other platform, premise below).
    assert_ne!(a_linux[..8], b_linux[..8], "premise: the fixes show apart");
    let lines: Vec<&str> = echo.lines().collect();
    assert_eq!(lines.len(), 3, "the source patch and both builds:\n{echo}");
    assert!(
        lines.iter().all(|line| line.contains(&a_linux[..8]))
            && !echo.contains(&b_linux[..8])
            && echo.contains(&platform_purl(OTHER_PLATFORM)),
        "the echo lists the patches the run uses:\n{echo}\nall of stdout:\n{stdout}"
    );
    let after_echo = stdout.split_once("Selected:\n").unwrap().1;
    assert!(
        after_echo.contains(FIXED_BY_B),
        "the note names what the settled selection leaves:\n{stdout}"
    );
    // And those are the patches the lock is pinned to.
    assert!(
        lock.contains(&format!("/patch-registry/gem/{TOKEN}/{UUID}/\n"))
            && lock.contains(&format!(
                "  {DEP} ({DEP_VERSION}-{OTHER_PLATFORM}) sha256={}\n",
                sha_of(Some(OTHER_PLATFORM))
            )),
        "{lock}"
    );

    // `--json`: the same selection in the events, the same note as a warning.
    let (code, stdout, stderr, _) = get(true);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    let mut pinned: Vec<&str> = env["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["details"]["mode"] == "hosted" && e["action"] == "applied")
        .filter_map(|e| e["uuid"].as_str())
        .collect();
    pinned.sort_unstable();
    let mut expected = [a_arm.as_str(), a_linux.as_str()];
    expected.sort_unstable();
    assert_eq!(pinned, expected, "{env}");
    let waiting = warnings_with_code(&env, "merged_patch_pending");
    let [detail] = waiting.as_slice() else {
        panic!("one merged-patch warning: {env}");
    };
    assert!(
        detail.contains(FIXED_BY_B) && !detail.contains(FIXED_BY_A),
        "{detail}"
    );
}

/// With the rollout's budget spent, a gem locked as platform builds is
/// deferred whole, its source patch included: nothing is written, the
/// builds are reported as deferred, and the run gives no platform warning
/// for a gem that was only deferred.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_scan_defers_a_platform_gem_whole() {
    let ruby_sha = sha256_of(&real_gem(PATCHED_LIB));
    let builds = [
        (PLATFORM, sha256_of(&real_gem_for(PATCHED_LIB, PLATFORM))),
        (
            OTHER_PLATFORM,
            sha256_of(&real_gem_for(PATCHED_LIB, OTHER_PLATFORM)),
        ),
    ];
    let server = MockServer::start().await;
    mount_api_with(&server, None, &ruby_sha, &builds).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let gemfile = format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n");
    let lock = platform_lock(&"1".repeat(64), &"2".repeat(64));
    std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
    std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();
    let uri = server.uri();
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--max-new-patches",
            "0",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 0, "{env}");
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        lock
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        gemfile
    );
    assert!(
        warnings_with_code(&env, "redirect_gem_platform_unsupported").is_empty(),
        "a deferred gem has every patch it needs: {env}"
    );
    let deferred: Vec<&str> = env["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["action"] == "skipped" && e["errorCode"] == "rollout_deferred")
        .filter_map(|e| e["purl"].as_str())
        .collect();
    assert!(
        !deferred.is_empty() && deferred.iter().all(|purl| purl.starts_with(PURL)),
        "the gem's builds are reported as deferred: {env}"
    );
}

/// The fix's source patch is not offered to the run, while the patch of
/// every locked build is: the gem is moved all the same, through the
/// registry of the first locked build's own patch (any patch registry of a
/// fix serves every build of it), each build pinned to its own patch, and
/// a warning says which registry that is and what follows. Once the source
/// patch is offered, a re-scan leaves the working pair as it is.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_scan_without_the_source_patch_takes_a_builds_registry() {
    let ruby_sha = sha256_of(&real_gem(PATCHED_LIB));
    let builds = [
        (PLATFORM, sha256_of(&real_gem_for(PATCHED_LIB, PLATFORM))),
        (
            OTHER_PLATFORM,
            sha256_of(&real_gem_for(PATCHED_LIB, OTHER_PLATFORM)),
        ),
    ];
    let server = MockServer::start().await;
    mount_fix_api(
        &server,
        UUID,
        PATCHED_LIB,
        None,
        &ruby_sha,
        &builds,
        &[("ruby", "forbidden")],
    )
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n"),
    )
    .unwrap();
    std::fs::write(
        proj.join("Gemfile.lock"),
        platform_lock(&"1".repeat(64), &"2".repeat(64)),
    )
    .unwrap();
    let pair = || {
        (
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        )
    };
    // The first locked build, as Bundler sorts the platforms.
    let first = PLATFORM.min(OTHER_PLATFORM);
    let anchor = platform_patch_uuid(UUID, first);
    let registry = format!("{}/patch-registry/gem/{TOKEN}/{anchor}/", server.uri());

    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 2, "one pin per locked build: {env}");
    assert!(
        warnings_with_code(&env, "redirect_gem_platform_unsupported").is_empty(),
        "{env}"
    );
    let said = warnings_with_code(&env, "redirect_gem_member_registry");
    let [detail] = said.as_slice() else {
        panic!("one member-registry warning: {env}");
    };
    assert_eq!(
        *detail,
        format!(
            "Gemfile.lock takes {DEP} {DEP_VERSION} from the patch registry of its `{first}` \
             gem's patch ({anchor}): the patch its builds were built from ({UUID}) is not \
             available to this run, and every patch registry of a fix serves every build of it. \
             The `source:` in Gemfile names that registry, so the line changes if `{first}` \
             leaves Gemfile.lock"
        )
    );
    let (gemfile, moved) = pair();
    assert!(
        gemfile.contains(&format!("source: \"{registry}\"")),
        "{gemfile}"
    );
    assert!(
        moved.contains(&format!(
            "  remote: {registry}\n  specs:\n    {DEP} ({DEP_VERSION}-{PLATFORM})\n    {DEP} \
             ({DEP_VERSION}-{OTHER_PLATFORM})\n"
        )),
        "{moved}"
    );
    for (platform, sha) in &builds {
        assert!(
            moved.contains(&format!(
                "  {DEP} ({DEP_VERSION}-{platform}) sha256={sha}\n"
            )),
            "{moved}"
        );
    }

    // The re-scans name the patch server, so that the lock's pin on this
    // loopback registry is read as the hosted pin it is.
    let uri = server.uri();
    let rescan = || {
        common::run_with_env(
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
                uri.as_str(),
                "--patch-server-url",
                uri.as_str(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ],
            &[],
        )
    };
    // A re-scan without the source patch changes nothing and says the same.
    let (code, stdout, stderr) = rescan();
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(pair(), (gemfile.clone(), moved.clone()), "{env}");
    assert_eq!(hosted_pinned(&env), 2, "{env}");
    assert_eq!(
        warnings_with_code(&env, "redirect_gem_member_registry").len(),
        1,
        "{env}"
    );
    assert_eq!(
        env["updates"],
        serde_json::json!([]),
        "the gem is on its fix: no newer patch is announced: {env}"
    );

    // The source patch is offered now: the pair works, and stays as it is.
    server.reset().await;
    mount_api_with(&server, None, &ruby_sha, &builds).await;
    let (code, stdout, stderr) = rescan();
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(pair(), (gemfile, moved), "nothing is rewritten: {env}");
    assert_eq!(hosted_pinned(&env), 2, "{env}");
    assert_eq!(
        env["updates"],
        serde_json::json!([]),
        "the source patch of the same fix is no newer patch: {env}"
    );
    assert!(
        warnings_with_code(&env, "redirect_gem_member_registry").is_empty()
            && warnings_with_code(&env, "redirect_gem_platform_unsupported").is_empty(),
        "{env}"
    );
}

/// A pair that already takes the gem from its patch registry, as an
/// earlier run (or an earlier development build, which pinned every
/// platform entry under the ruby gem's patch) left it:
///
/// * with a patch for every locked build the next scan converges: a
///   `CHECKSUMS` entry that is not its own patch's sha256 is set to it,
///   and nothing else of either file changes;
/// * once a locked build has no usable patch the pair is left exactly as
///   it is, and the warning says how to take the gem back upstream.
#[tokio::test(flavor = "multi_thread")]
async fn gem_hosted_pair_already_moved_converges_or_is_kept() {
    let ruby_sha = sha256_of(&real_gem(PATCHED_LIB));
    let builds = [
        (PLATFORM, sha256_of(&real_gem_for(PATCHED_LIB, PLATFORM))),
        (
            OTHER_PLATFORM,
            sha256_of(&real_gem_for(PATCHED_LIB, OTHER_PLATFORM)),
        ),
    ];
    let server = MockServer::start().await;
    mount_api_with(&server, None, &ruby_sha, &builds).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n"),
    )
    .unwrap();
    std::fs::write(
        proj.join("Gemfile.lock"),
        platform_lock(&"1".repeat(64), &"2".repeat(64)),
    )
    .unwrap();
    let pair = || {
        (
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        )
    };
    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    assert_eq!(code, 0, "{stdout}\nstderr:\n{stderr}");
    let (gemfile, moved) = pair();
    assert!(
        moved.contains(&format!("/patch-registry/gem/{TOKEN}/{UUID}/\n  specs:\n")),
        "premise: the pair takes the gem from its patch registry:\n{moved}"
    );

    // The pair as an earlier build pinned it: the same registry, and for
    // one build the sha256 of an archive that is not its patch's.
    let earlier = moved.replace(&builds[1].1, &"c".repeat(64));
    assert_ne!(earlier, moved);
    std::fs::write(proj.join("Gemfile.lock"), &earlier).unwrap();
    let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(
        pair(),
        (gemfile.clone(), moved.clone()),
        "the checksum follows its patch, and nothing else changes: {env}"
    );
    assert!(
        warnings_with_code(&env, "redirect_gem_platform_unsupported").is_empty(),
        "{env}"
    );
    assert_eq!(hosted_pinned(&env), 2, "one pin per locked build: {env}");

    // One locked build loses its patch: the pair stays, and the run says
    // how to take the gem back.
    for kept in [&moved, &earlier] {
        std::fs::write(proj.join("Gemfile.lock"), kept).unwrap();
        server.reset().await;
        mount_fix_api(
            &server,
            UUID,
            PATCHED_LIB,
            None,
            &ruby_sha,
            &builds,
            &[(OTHER_PLATFORM, "withdrawn")],
        )
        .await;
        let (code, stdout, stderr) = hosted_scan_json(&proj, &server.uri());
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
        assert_eq!(
            pair(),
            (gemfile.clone(), kept.clone()),
            "neither file changes: {env}"
        );
        let skipped = warnings_with_code(&env, "redirect_gem_platform_unsupported");
        let [detail] = skipped.as_slice() else {
            panic!("one platform skip: {env}");
        };
        assert!(
            detail.contains(&format!(
                "no patch is available for `{DEP} ({DEP_VERSION}-{OTHER_PLATFORM})`"
            )) && detail.ends_with(&format!(
                "Gemfile.lock already takes {DEP} from a Socket patch registry and is left as \
                 it is: run `socket-patch rollback {PURL}` to put the gem back on its upstream \
                 registry, or scan again once every locked build has a patch of one fix"
            )),
            "{detail}"
        );
    }
}

/// A lock that names the gem only as platform builds, beside a plain
/// gem, and a fix without a patch for every locked platform:
/// the run refuses the gem. The lock still resolves it, so the closing
/// totals count its advisory as left to patch, in hosted mode (nothing
/// installed) and in vendored mode (beside the installed platform copy).
#[tokio::test(flavor = "multi_thread")]
async fn refused_platform_gem_is_counted_as_left_to_patch() {
    const LEFT: &str =
        "\n1 vulnerability left to patch: 1 is in packages this run did not patch.\n";
    let arm_sha = sha256_of(&real_gem_for(PATCHED_LIB, PLATFORM));
    for mode in ["hosted", "vendored"] {
        let server = MockServer::start().await;
        // The lookup names the advisory the patch fixes, as the service
        // does (the totals count advisories), and only for a run that
        // asks about the gem.
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": [],
                "canAccessPaidPatches": false,
            })))
            .with_priority(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .and(body_string_contains(DEP))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": [{
                    "purl": PURL,
                    "patches": [{
                        "uuid": UUID, "purl": PURL, "tier": "free",
                        "cveIds": [], "ghsaIds": [GHSA], "severity": "high",
                        "title": "gem stale-install fixture"
                    }]
                }],
                "canAccessPaidPatches": false,
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        mount_api_with(
            &server,
            None,
            &sha256_of(&real_gem(PATCHED_LIB)),
            &[(PLATFORM, arm_sha.clone())],
        )
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let gemfile = format!(
            "source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\ngem \
             \"plain-probe-gem\", \"1.0.0\"\n"
        );
        // The plain gem makes the lock one that lists ruby-platform gems
        // too, as every real lock does (nokogiri beside racc).
        let lock = platform_lock(&"1".repeat(64), &"2".repeat(64))
            .replace("  specs:\n", "  specs:\n    plain-probe-gem (1.0.0)\n")
            .replace(
                "DEPENDENCIES\n",
                "DEPENDENCIES\n  plain-probe-gem (= 1.0.0)\n",
            );
        assert!(
            lock.contains("    plain-probe-gem (1.0.0)\n")
                && !lock.contains(&format!("    {DEP} ({DEP_VERSION})\n")),
            "the lock holds a plain gem, and {DEP} as platform builds only:\n{lock}"
        );
        std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
        std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();
        if mode == "vendored" {
            install_real_gem_for(&project_home(&proj), UPSTREAM_LIB, PLATFORM);
        }

        let uri = server.uri();
        let (code, stdout, stderr) = common::run_with_env(
            &proj,
            &[
                "scan",
                "--mode",
                mode,
                "--yes",
                "--cwd",
                proj.to_str().unwrap(),
                "--api-url",
                uri.as_str(),
                "--patch-server-url",
                uri.as_str(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ],
            &[],
        );
        assert_eq!(code, 0, "{mode}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        // The premise: the run refused the gem for a platform that has
        // no patch.
        let refusal = match mode {
            "hosted" => {
                format!("no patch is available for `{DEP} ({DEP_VERSION}-{OTHER_PLATFORM})`")
            }
            _ => format!(
                "no patch of this fix is available for every platform gem of `{DEP}` that \
                 Gemfile.lock locks (`{OTHER_PLATFORM}`: no patch on offer"
            ),
        };
        assert!(
            stderr.contains(&refusal),
            "{mode}: the run refuses the gem\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
            lock,
            "{mode}: the lock is untouched"
        );
        assert!(
            stdout.ends_with(LEFT),
            "{mode}: the refused gem is left to patch\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

/// A checkout with nothing installed whose lock names the gem only as
/// platform builds, beside a plain gem: a vendored run and an agent run
/// ask the patch service about the gem, as a hosted run does (#2394).
/// The fix has no patch for one locked platform, so the vendored run
/// skips the gem by name and counts its advisory as left to patch
/// where it used to end with "Nothing left to patch." The agent run,
/// which patches installed copies only, counts the gem among the
/// packages that are not installed and leaves it.
#[tokio::test(flavor = "multi_thread")]
async fn platform_only_gem_is_looked_up_on_a_fresh_checkout() {
    const LEFT: &str =
        "\n1 vulnerability left to patch: 1 is in packages this run did not patch.\n";
    let arm_sha = sha256_of(&real_gem_for(PATCHED_LIB, PLATFORM));
    for mode in ["vendored", "agent"] {
        let server = MockServer::start().await;
        // The service answers for the gem only when the run asks about it.
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": [],
                "canAccessPaidPatches": false,
            })))
            .with_priority(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .and(body_string_contains(DEP))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": [{
                    "purl": PURL,
                    "patches": [{
                        "uuid": UUID, "purl": PURL, "tier": "free",
                        "cveIds": [], "ghsaIds": [GHSA], "severity": "high",
                        "title": "gem stale-install fixture"
                    }]
                }],
                "canAccessPaidPatches": false,
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        mount_api_with(
            &server,
            None,
            &sha256_of(&real_gem(PATCHED_LIB)),
            &[(PLATFORM, arm_sha.clone())],
        )
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let gemfile = format!(
            "source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\ngem \
             \"plain-probe-gem\", \"1.0.0\"\n"
        );
        let lock = platform_lock(&"1".repeat(64), &"2".repeat(64))
            .replace("  specs:\n", "  specs:\n    plain-probe-gem (1.0.0)\n")
            .replace(
                "DEPENDENCIES\n",
                "DEPENDENCIES\n  plain-probe-gem (= 1.0.0)\n",
            );
        assert!(
            lock.contains("    plain-probe-gem (1.0.0)\n")
                && !lock.contains(&format!("    {DEP} ({DEP_VERSION})\n")),
            "the lock holds a plain gem, and {DEP} as platform builds only:\n{lock}"
        );
        std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
        std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();

        let uri = server.uri();
        let (code, stdout, stderr) = common::run_with_env(
            &proj,
            &[
                "scan",
                "--mode",
                mode,
                "--yes",
                "--cwd",
                proj.to_str().unwrap(),
                "--api-url",
                uri.as_str(),
                "--patch-server-url",
                uri.as_str(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ],
            &[],
        );
        let asked = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path().ends_with("/patches/batch"))
            .any(|request| String::from_utf8_lossy(&request.body).contains(DEP));
        assert!(
            asked,
            "{mode}: the lookup names the gem the lock holds as platform builds\n\
             stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
            lock,
            "{mode}: the lock is untouched"
        );
        assert!(
            !proj.join(".socket").join("vendor").exists(),
            "{mode}: nothing is vendored"
        );
        assert_eq!(code, 0, "{mode}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        if mode == "vendored" {
            // One locked platform has no patch, so the gem is skipped.
            assert!(
                stderr.contains(&format!(
                    "no patch of this fix is available for every platform gem of `{DEP}` that \
                     Gemfile.lock locks (`{OTHER_PLATFORM}`: no patch on offer"
                )),
                "{mode}: the run names the gem it skips\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(
                stdout.ends_with(LEFT),
                "{mode}: the skipped gem is left to patch\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
        } else {
            assert!(
                stderr.contains(
                    "Note: 2 packages from project lockfiles are not yet installed \
                     (lockfile-only)."
                ),
                "{mode}: both locked gems count as not installed\n\
                 stdout:\n{stdout}\nstderr:\n{stderr}"
            );
        }
    }
}

/// The same checkout, with a patch for every locked platform: the
/// vendored run vendors the gem from the lock alone (#2394). Nothing is
/// installed, so the patched platform gems the service serves are all it
/// has: one tree per locked platform under the directory of the fix's
/// source patch, the lock's entries moved to that path, and the ledger
/// recording each platform's own patch.
#[tokio::test(flavor = "multi_thread")]
async fn platform_only_gem_is_vendored_from_the_lock_alone() {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha512};
    let server = MockServer::start().await;
    let platforms = [PLATFORM, OTHER_PLATFORM];
    let prebuilds = platforms.map(|platform| real_gem_for(PATCHED_LIB, platform));
    mount_api_with(
        &server,
        None,
        &sha256_of(&real_gem(PATCHED_LIB)),
        &[
            (PLATFORM, sha256_of(&prebuilds[0])),
            (OTHER_PLATFORM, sha256_of(&prebuilds[1])),
        ],
    )
    .await;
    // The service answers for the gem only when the run asks about it.
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .and(|request: &wiremock::Request| !String::from_utf8_lossy(&request.body).contains(DEP))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [],
            "canAccessPaidPatches": false,
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    // The package reference of each platform gem's patch, as vendored mode
    // reads it: the patched gem and its stub gemspec.
    let mut results = serde_json::Map::new();
    for (platform, gem) in platforms.iter().zip(&prebuilds) {
        let uuid = platform_patch_uuid(UUID, platform);
        let leaf = format!("{DEP}-{DEP_VERSION}-{platform}");
        let stub = format!(
            "Gem::Specification.new do |s|\n  s.name = \"{DEP}\".freeze\n  s.version = \
             \"{DEP_VERSION}\".freeze\n  s.platform = \"{platform}\".freeze\n  s.summary = \
             \"fixture\".freeze\n  s.authors = [\"e2e\".freeze]\n  s.licenses = \
             [\"MIT\".freeze]\n  s.files = [\"lib/stale_probe_gem.rb\".freeze]\n  \
             s.require_paths = [\"lib\".freeze]\nend\n"
        );
        let mut artifacts = Vec::new();
        for (kind, file, bytes) in [
            ("tarball", format!("{leaf}.gem"), gem.clone()),
            (
                "gem-stub-gemspec",
                format!("{leaf}.gemspec"),
                stub.into_bytes(),
            ),
        ] {
            let route = format!("/patch/gem/{DEP}/{DEP_VERSION}/{TOKEN}/{uuid}/{file}");
            artifacts.push(serde_json::json!({
                "kind": kind,
                "url": format!("{}{route}", server.uri()),
                "integrity": { "sha512": format!(
                    "sha512-{}",
                    base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&bytes))
                ) },
            }));
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(
                    ResponseTemplate::new(200).set_body_raw(bytes, "application/octet-stream"),
                )
                .mount(&server)
                .await;
        }
        results.insert(
            uuid,
            serde_json::json!({
                "status": "granted",
                "purl": platform_purl(platform),
                "url": artifacts[0]["url"],
                "rebuiltFromUuid": UUID,
                "artifacts": artifacts,
            }),
        );
    }
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let asked: serde_json::Map<String, serde_json::Value> = body["uuids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|uuid| uuid.as_str())
                .filter_map(|uuid| Some((uuid.to_string(), results.get(uuid)?.clone())))
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": asked }))
        })
        .with_priority(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let gemfile = format!("source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n");
    let lock = platform_lock(
        &sha256_of(&real_gem_for(UPSTREAM_LIB, PLATFORM)),
        &sha256_of(&real_gem_for(UPSTREAM_LIB, OTHER_PLATFORM)),
    );
    std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
    std::fs::write(proj.join("Gemfile.lock"), &lock).unwrap();

    let uri = server.uri();
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &[
            "scan",
            "--mode",
            "vendored",
            "--yes",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--patch-server-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(
        env["lockfileOnlyPackages"], 1,
        "the gem is in the lock and not installed: {env}"
    );
    assert_eq!(
        env["summary"]["applied"], 2,
        "one applied event per platform gem: {env}"
    );
    let copy = proj
        .join(".socket")
        .join("vendor")
        .join("gem")
        .join(UUID)
        .join(format!("{DEP}-{DEP_VERSION}"));
    for platform in platforms {
        assert_eq!(
            std::fs::read_to_string(copy.join(platform).join("lib").join("stale_probe_gem.rb"))
                .unwrap_or_default(),
            PATCHED_LIB,
            "{platform}: the vendored tree holds the patched file\n{env}\nstderr:\n{stderr}"
        );
    }
    let vendored_lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    assert!(
        vendored_lock.contains(&format!(
            "PATH\n  remote: .socket/vendor/gem/{UUID}/{DEP}-{DEP_VERSION}"
        )) && !vendored_lock.contains(&format!("    {DEP} ({DEP_VERSION})\n")),
        "the lock takes every platform entry from the vendored path:\n{vendored_lock}"
    );
    let ledger: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(proj.join(".socket").join("vendor").join("state.json")).unwrap(),
    )
    .unwrap();
    let mut built: Vec<(String, String)> = ledger["entries"]
        .as_object()
        .into_iter()
        .flat_map(|entries| entries.values())
        .flat_map(|entry| entry["gemBuilds"].as_array().cloned().unwrap_or_default())
        .map(|build| {
            let field = |key: &str| build[key].as_str().unwrap_or_default().to_string();
            (field("platform"), field("uuid"))
        })
        .collect();
    built.sort();
    let mut expected: Vec<(String, String)> = platforms
        .iter()
        .map(|platform| (platform.to_string(), platform_patch_uuid(UUID, platform)))
        .collect();
    expected.sort();
    assert_eq!(
        built, expected,
        "each platform's tree under its own patch: {ledger}"
    );
}

/// Human output of the run that refreshes: one progress line per kind,
/// no warning, and the committed archive in the files to commit.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_reports_progress_lines_and_the_archive_to_commit() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    install_real_gem(&project_home(&proj), UPSTREAM_LIB);
    let leaf = format!("{DEP}-{DEP_VERSION}");
    let committed = proj
        .join("vendor")
        .join("cache")
        .join(format!("{leaf}.gem"));
    std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
    std::fs::write(&committed, real_gem(UPSTREAM_LIB)).unwrap();

    let uri = server.uri();
    let (code, stdout, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains(&format!(
            "Replaced the installed copy of 1 gem with the patched build: {DEP} {DEP_VERSION}."
        )) && stderr.contains(&format!(
            "Replaced 1 archive in Bundler's cache dir with the patched gem: {DEP} {DEP_VERSION}."
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("still unpatched"), "{stderr}");
    assert!(
        stdout.contains(&format!("vendor/cache/{leaf}.gem")),
        "the replaced archive is a file to commit:\n{stdout}"
    );
}

/// What a `bundle pristine` that failed on the lock's checksum leaves of
/// the upstream gem in `home` (#2950): the gemspec and the archive RubyGems
/// installed it from, and no gem dir. Returns (gem dir, archive, gemspec).
fn leave_archive_without_gem_dir(home: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let gem_dir = install_real_gem(home, UPSTREAM_LIB);
    std::fs::remove_dir_all(&gem_dir).unwrap();
    let leaf = format!("{DEP}-{DEP_VERSION}");
    (
        gem_dir,
        home.join("cache").join(format!("{leaf}.gem")),
        home.join("specifications").join(format!("{leaf}.gemspec")),
    )
}

/// #2950: a project gem home that lost the gem dir of a wired gem and kept
/// its upstream archive makes every `bundle install` fail on the lock's
/// checksum (Bundler installs from that archive before it fetches). The
/// scan replaces the archive with the verified patched gem and leaves the
/// rest as it is: the next `bundle install` installs the patched gem from
/// it. The same run's `--vex` attests the gem once the probe re-verified
/// the archive, and a re-scan has nothing left to say.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_replaces_the_archive_of_a_gem_left_without_its_gem_dir() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let (gem_dir, archive, spec) = leave_archive_without_gem_dir(&home);
    let spec_before = std::fs::read(&spec).unwrap();

    let vex_path = proj.join("out.vex.json");
    let uri = server.uri();
    let args = scan_args(
        &proj,
        &uri,
        &[
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
    );
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(
        stale_warnings(&env).is_empty(),
        "nothing is left stale: {env}"
    );
    let notes = warnings_with_code(&env, "redirect_gem_install_refreshed");
    assert_eq!(notes.len(), 1, "{env}");
    assert!(
        notes[0].contains(&archive.display().to_string())
            && notes[0].contains("no gem directory")
            && notes[0].contains("`bundle install` installs the gem from it"),
        "{notes:?}"
    );
    assert_eq!(
        std::fs::read(&archive).unwrap(),
        patched,
        "the archive Bundler installs the gem from is the patched one"
    );
    assert_eq!(std::fs::read(&spec).unwrap(), spec_before);
    assert!(!gem_dir.exists(), "the scan installs nothing itself");
    assert!(
        !home.join(".socket-patch-refresh").exists(),
        "no stage left"
    );
    let doc = std::fs::read_to_string(&vex_path).expect("VEX written");
    assert!(
        doc.contains(PURL),
        "attested as a fresh checkout is:\n{doc}"
    );

    // Human re-scan: nothing to replace, nothing to warn about.
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !stderr.contains("unpatched") && !stderr.contains("eplaced"),
        "a re-scan has nothing to refresh or to warn about:\n{stderr}"
    );
}

/// The human run names the gem and the one command left to run, and does
/// not call the home's archive a file to commit. A leftover archive with
/// no gemspec beside it is the same hazard, and is replaced the same way.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_leftover_archive_is_reported_with_the_install_to_run() {
    for keep_gemspec in [true, false] {
        let server = MockServer::start().await;
        let patched = real_gem(PATCHED_LIB);
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let (_, archive, spec) = leave_archive_without_gem_dir(&project_home(&proj));
        if !keep_gemspec {
            std::fs::remove_file(&spec).unwrap();
        }

        let uri = server.uri();
        let (code, stdout, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &[]);
        assert_eq!(code, 0, "{stderr}");
        assert!(
            stderr.contains(&format!(
                "1 gem has no gem directory beside the unpatched archive in the gem home; \
                 replaced the archive with the patched gem: {DEP} {DEP_VERSION}. Run `bundle \
                 install` to install it."
            )),
            "gemspec kept: {keep_gemspec}\n{stderr}"
        );
        assert!(!stderr.contains("still"), "{stderr}");
        assert!(
            !stdout.contains(&format!("{DEP}-{DEP_VERSION}.gem")),
            "a gem home's archive is not a file to commit:\n{stdout}"
        );
        assert!(
            stdout.contains("Reinstall from the updated lockfile")
                && !stdout.contains("nothing to reinstall"),
            "the gem is still to be installed:\n{stdout}"
        );
        assert_eq!(std::fs::read(&archive).unwrap(), patched);
    }
}

/// A leftover archive that already is the patched gem (the state the scan
/// leaves, before `bundle install` runs) is healthy: nothing is fetched,
/// replaced or warned about.
#[tokio::test(flavor = "multi_thread")]
async fn a_patched_archive_without_a_gem_dir_stays_quiet() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (_, archive, _) = leave_archive_without_gem_dir(&project_home(&proj));
    std::fs::write(&archive, &patched).unwrap();

    let uri = server.uri();
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert!(
        warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "{env}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), patched);
}

/// A gem that is installed in one of the project's gem homes is the copy
/// Bundler uses: an upstream archive left without a gem dir in another of
/// them (the tree of an earlier Ruby) is installed from by nothing, and is
/// neither replaced nor warned about, nor does it keep the gem out of the
/// same run's `--vex`.
#[tokio::test(flavor = "multi_thread")]
async fn a_leftover_archive_beside_an_installed_copy_elsewhere_stays_quiet() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    install_real_gem(&project_home(&proj), PATCHED_LIB);
    let earlier = proj
        .join("vendor")
        .join("bundle")
        .join("ruby")
        .join("3.2.0");
    let (_, archive, _) = leave_archive_without_gem_dir(&earlier);

    let vex_path = proj.join("out.vex.json");
    let uri = server.uri();
    let args = scan_args(
        &proj,
        &uri,
        &[
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
    );
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert!(
        warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "{env}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), real_gem(UPSTREAM_LIB));
    let doc = std::fs::read_to_string(&vex_path).expect("VEX written");
    assert!(doc.contains(PURL), "the installed copy is attested:\n{doc}");
}

/// Where the patched gem cannot be had, nothing is changed and the warning
/// names the hazard and the files whose removal lets `bundle install`
/// fetch the patched gem. The same run's `--vex` does not attest a gem
/// whose only archive on disk is the upstream one. `--dry-run` only says
/// what a wet run would replace.
#[tokio::test(flavor = "multi_thread")]
async fn a_leftover_archive_that_is_not_replaced_is_warned_about_and_not_attested() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (gem_dir, archive, spec) = leave_archive_without_gem_dir(&project_home(&proj));
    let upstream = real_gem(UPSTREAM_LIB);
    let gemfile = std::fs::read(proj.join("Gemfile")).unwrap();
    let uri = server.uri();

    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--dry-run"]),
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    let would = warnings_with_code(&env, "redirect_gem_install_would_refresh");
    assert_eq!(would.len(), 1, "{env}");
    assert!(
        would[0].contains(&archive.display().to_string()) && would[0].contains("would replace"),
        "{would:?}"
    );
    let (code, _, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--dry-run"]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains(&format!(
            "1 gem has no gem directory beside the unpatched archive in the gem home; would \
             replace the archive with the patched gem: {DEP} {DEP_VERSION}."
        )) && !stderr.contains("Run `bundle install` to install it"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), upstream);
    assert_eq!(std::fs::read(proj.join("Gemfile")).unwrap(), gemfile);

    // The patch registry serves no archive: the wet run changes nothing.
    let vex_path = proj.join("out.vex.json");
    let args = scan_args(
        &proj,
        &uri,
        &[
            "--json",
            "--vex",
            vex_path.to_str().unwrap(),
            "--vex-product",
            "pkg:gem/app@1.0.0",
        ],
    );
    let (code, stdout, stderr) = common::run_with_env(&proj, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    let warnings = stale_warnings(&env);
    assert_eq!(warnings.len(), 1, "{env}\n{stderr}");
    for needle in [
        format!(
            "its gem home still holds its unpatched archive at {} with no gem directory, which \
             was not replaced (",
            archive.display()
        ),
        "`bundle install` fails on the lock's checksum or brings the unpatched gem back"
            .to_string(),
        format!(
            "Re-run `socket-patch scan` to retry, or remove {}, {} and run `bundle install`",
            spec.display(),
            archive.display()
        ),
    ] {
        assert!(
            warnings[0].contains(&needle),
            "missing {needle:?}: {warnings:?}"
        );
    }
    assert!(
        !warnings[0].contains(&gem_dir.display().to_string()),
        "a gem dir that is not there is not something to remove: {warnings:?}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), upstream);
    assert!(spec.exists() && !gem_dir.exists());
    if let Ok(doc) = std::fs::read_to_string(&vex_path) {
        assert!(
            !doc.contains(PURL),
            "not attested over the upstream archive:\n{doc}"
        );
    }
    assert_ne!(code, 0, "nothing to attest fails the VEX step:\n{stdout}");

    // The human run: one warning, with the remedy as a command.
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &[]);
    assert_eq!(code, 0, "{stderr}");
    for needle in [
        "Warning: 1 gem still has unpatched files or archives on disk after the switch to \
         hosted patches."
            .to_string(),
        format!(
            "run `rm -f {} {} && bundle install`",
            shell_word(&spec),
            shell_word(&archive)
        ),
    ] {
        assert!(stderr.contains(&needle), "missing {needle:?}:\n{stderr}");
    }
}

/// A shared gem home is not this project's to change: its leftover archive
/// is named and left alone, and replaced only on `--gem-refresh-shared`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_leftover_archive_in_a_shared_gem_home_is_left_alone_unless_asked() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = tmp.path().join("system-home");
    let bin_dir = tmp.path().join("fake-bin");
    stage_system_home_copy(&home, &bin_dir);
    let (_, archive, _) = leave_archive_without_gem_dir(&home);
    let path_env = [("PATH", bin_dir.to_str().unwrap())];

    let uri = server.uri();
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &path_env);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\n{stderr}");
    let warnings = stale_warnings(&env);
    assert_eq!(warnings.len(), 1, "{env}");
    for needle in [
        "Other projects may load that shared gem home, so it was left alone",
        "`--gem-refresh-shared`",
    ] {
        assert!(
            warnings[0].contains(needle),
            "missing {needle:?}: {warnings:?}"
        );
    }
    assert_eq!(std::fs::read(&archive).unwrap(), real_gem(UPSTREAM_LIB));

    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &path_env);
    assert_eq!(code, 0, "{stderr}");
    for needle in [
        format!(
            "  - Shared gem home {} (left alone, other projects may load it): {DEP} {DEP_VERSION}.",
            home.display()
        ),
        "Bundler installs a gem that has no gem directory from the archive left in its gem home."
            .to_string(),
    ] {
        assert!(stderr.contains(&needle), "missing {needle:?}:\n{stderr}");
    }
    assert!(
        !stderr.contains("reuses an installed gem"),
        "no installed gem is there to reuse:\n{stderr}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), real_gem(UPSTREAM_LIB));

    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--gem-refresh-shared"]),
        &path_env,
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert_eq!(std::fs::read(&archive).unwrap(), patched);
}

/// `--dry-run` writes nothing and says what a wet run would refresh.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_dry_run_only_says_what_it_would_replace() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let upstream = real_gem(UPSTREAM_LIB);
    let gemfile = std::fs::read(proj.join("Gemfile")).unwrap();

    let uri = server.uri();
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--dry-run"]),
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    let would = warnings_with_code(&env, "redirect_gem_install_would_refresh");
    assert_eq!(would.len(), 1, "{env}");
    assert!(
        would[0].contains(&gem_dir.display().to_string()),
        "{would:?}"
    );
    assert!(stale_warnings(&env).is_empty(), "{env}");

    let (code, _, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--dry-run"]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains(&format!(
            "Would replace the installed copy of 1 gem with the patched build: {DEP} {DEP_VERSION}."
        )),
        "{stderr}"
    );

    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
    assert_eq!(
        std::fs::read(home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"))).unwrap(),
        upstream
    );
    assert_eq!(std::fs::read(proj.join("Gemfile")).unwrap(), gemfile);
    assert!(
        !server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .any(|r| r.url.path().ends_with(".gem")),
        "a dry run downloads no archive"
    );
}

/// The archive the server sends is not the one the grant pins: nothing of
/// it is used, the install stays as it was, the warning says why, and the
/// run still exits 0. `--no-gem-install-refresh` does not even ask.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_uses_no_byte_of_an_unverified_archive() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    // Same gem, other bytes.
    serve_patched_gem(
        &server,
        real_gem("module StaleProbeGem\n  EVIL = true\nend\n"),
    )
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let cache = home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"));

    let uri = server.uri();
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(
        code, 0,
        "a failed refresh never fails the scan: {env}\n{stderr}"
    );
    let details = stale_warnings(&env);
    assert_eq!(details.len(), 1, "{env}");
    assert!(
        details[0].contains("does not have the pinned sha256"),
        "{}",
        details[0]
    );
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
    assert_eq!(std::fs::read(&cache).unwrap(), real_gem(UPSTREAM_LIB));
    assert!(!home.join(".socket-patch-refresh").exists());

    let before = server.received_requests().await.unwrap_or_default().len();
    let (code, stdout, _) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--no-gem-install-refresh"]),
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}");
    let details = stale_warnings(&env);
    assert!(
        details.len() == 1 && details[0].contains("`--no-gem-install-refresh` is set"),
        "{env}"
    );
    let asked_for_gem = server.received_requests().await.unwrap_or_default()[before..]
        .iter()
        .any(|r| r.url.path().ends_with(".gem"));
    assert!(!asked_for_gem, "an opted-out run downloads no archive");
}

/// A gem home outside the project is left exactly as it was, under ONE
/// human warning that names the gem, the home, and the remedy as a
/// command; `--gem-refresh-shared` refreshes it like a project-local one.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn refresh_leaves_a_shared_gem_home_alone_unless_asked() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = tmp.path().join("system-home");
    let bin_dir = tmp.path().join("fake-bin");
    stage_system_home_copy(&home, &bin_dir);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let cache = home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"));
    let path_env = [("PATH", bin_dir.to_str().unwrap())];

    let uri = server.uri();
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &path_env);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        installed_lib(&gem_dir),
        UPSTREAM_LIB,
        "the shared home is not touched"
    );
    assert_eq!(std::fs::read(&cache).unwrap(), real_gem(UPSTREAM_LIB));
    assert_eq!(
        stderr.matches("still unpatched on disk").count(),
        1,
        "one stale-install warning:\n{stderr}"
    );
    for needle in [
        "Warning: 1 gem is still unpatched on disk after the switch to hosted patches.",
        &format!(
            "  - Shared gem home {} (left alone, other projects may load it): {DEP} {DEP_VERSION}.",
            home.display()
        ),
        "run `bundle config set --local path vendor/bundle && bundle install`",
        "`--gem-refresh-shared`",
    ] {
        assert!(stderr.contains(needle), "missing {needle:?}:\n{stderr}");
    }

    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--gem-refresh-shared"]),
        &path_env,
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    assert_eq!(std::fs::read(&cache).unwrap(), patched);
}

/// rubygems.org's stand-in under `/upstream` (`SOCKET_RUBYGEMS_URL`): the
/// compact index entry naming the upstream archive's sha256, and its
/// download.
async fn serve_upstream_gem(server: &MockServer, upstream: &[u8]) {
    serve_upstream_gem_indexed_as(server, upstream, &sha256_of(upstream)).await;
}

/// [`serve_upstream_gem`] with the index's `checksum:` written as
/// `digest`: the gem's sha256 in whichever encoding the server uses.
async fn serve_upstream_gem_indexed_as(server: &MockServer, upstream: &[u8], digest: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/upstream/info/{DEP}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("---\n{DEP_VERSION} |checksum:{digest}\n")),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/upstream/gems/{DEP}-{DEP_VERSION}.gem")))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(upstream.to_vec(), "application/octet-stream"),
        )
        .mount(server)
        .await;
}

/// The unwind direction: `rollback` puts the lock back on rubygems.org and
/// the project's installed gem and archives back on the upstream gem,
/// verified against the sha256 the compact index names.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_after_rollback_restores_the_upstream_gem() {
    let server = MockServer::start().await;
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    serve_upstream_gem(&server, &upstream).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let leaf = format!("{DEP}-{DEP_VERSION}");
    let cache = home.join("cache").join(format!("{leaf}.gem"));
    let committed = proj
        .join("vendor")
        .join("cache")
        .join(format!("{leaf}.gem"));
    std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
    std::fs::write(&committed, &upstream).unwrap();

    let uri = server.uri();
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "scan refreshed it");
    // The lock as `bundle install` leaves it once the pin is installed.
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();

    let rubygems = format!("{uri}/upstream");
    let rollback = |extra: &[&'static str]| {
        let mut args = vec![
            "rollback",
            PURL,
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ];
        args.extend_from_slice(extra);
        common::run_with_env(&proj, &args, &[("SOCKET_RUBYGEMS_URL", rubygems.as_str())])
    };

    // A dry run says what it would do and changes nothing.
    let (code, stdout, stderr) = rollback(&["--dry-run"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains(&format!(
            "Would replace the installed copy of 1 gem with the upstream build: {DEP} {DEP_VERSION}."
        )),
        "{stdout}"
    );
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);

    let (code, stdout, stderr) = rollback(&["--json"]);
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    assert!(
        !lock.contains("/patch-registry/"),
        "the lock is back on upstream:\n{lock}"
    );
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
    assert_eq!(std::fs::read(&cache).unwrap(), upstream);
    assert_eq!(std::fs::read(&committed).unwrap(), upstream);
    assert_eq!(
        warnings_with_code(&env, "upstream_gem_install_refreshed").len(),
        2,
        "the install and the committed archive: {env}"
    );
    assert!(
        warnings_with_code(&env, "upstream_gem_stale_cache").is_empty()
            && warnings_with_code(&env, "upstream_gem_stale_install").is_empty(),
        "nothing is left on the patched build: {env}"
    );
}

/// The unwind of #2950's repair: the scan left the patched archive in a
/// gem home with no gem dir, for the `bundle install` that follows it. A
/// `rollback` run before that install puts the lock back on the upstream
/// checksum, so it brings that archive back to the upstream gem too: else
/// `bundle install` would fail on the checksum of the patched one.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_restores_the_archive_of_a_gem_left_without_its_gem_dir() {
    let server = MockServer::start().await;
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    serve_upstream_gem(&server, &upstream).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (gem_dir, archive, spec) = leave_archive_without_gem_dir(&project_home(&proj));

    let uri = server.uri();
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        std::fs::read(&archive).unwrap(),
        patched,
        "the scan replaced the leftover archive"
    );
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();

    let rubygems = format!("{uri}/upstream");
    let rollback = |extra: &[&'static str]| {
        let mut args = vec![
            "rollback",
            PURL,
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ];
        args.extend_from_slice(extra);
        common::run_with_env(&proj, &args, &[("SOCKET_RUBYGEMS_URL", rubygems.as_str())])
    };

    let (code, stdout, stderr) = rollback(&["--dry-run"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains(&format!(
            "1 gem has no gem directory beside the patched archive in the gem home; would \
             replace the archive with the upstream gem: {DEP} {DEP_VERSION}."
        )),
        "{stdout}\n{stderr}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), patched);

    let (code, stdout, stderr) = rollback(&["--json"]);
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    assert!(
        !lock.contains("/patch-registry/"),
        "the lock is back on upstream:\n{lock}"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), upstream);
    assert!(spec.exists() && !gem_dir.exists());
    let notes = warnings_with_code(&env, "upstream_gem_install_refreshed");
    assert_eq!(notes.len(), 1, "{env}");
    assert!(
        notes[0].contains(&archive.display().to_string()) && notes[0].contains("no gem directory"),
        "{notes:?}"
    );
    assert!(
        warnings_with_code(&env, "upstream_gem_stale_install").is_empty(),
        "nothing is left on the patched build: {env}"
    );
}

/// #2086: `rollback` / `remove` of a hosted gem whose patched copy sits in
/// a shared gem home leave that copy alone and warn about it. The warning
/// names no re-run with `--gem-refresh-shared`: the first run removed the
/// wiring, so a second one has nothing to unwind. It names the
/// project-local path, and the files whose removal makes `bundle install`
/// fetch the upstream gem into the shared home. The generic reinstall note
/// does not claim that the next install replaces the copy.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_names_no_rerun_for_a_shared_gem_home() {
    const UNWINDS: [&[&str]; 2] = [&["rollback", "--yes"], &["remove", PURL, "--yes"]];
    for (unwind, json) in UNWINDS
        .into_iter()
        .flat_map(|unwind| [(unwind, false), (unwind, true)])
    {
        let case = format!("{unwind:?} json={json}");
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        serve_upstream_gem(&server, &upstream).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let home = tmp.path().join("system-home");
        let bin_dir = tmp.path().join("fake-bin");
        stage_system_home_copy(&home, &bin_dir);
        let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
        let leaf = format!("{DEP}-{DEP_VERSION}");
        let cache = home.join("cache").join(format!("{leaf}.gem"));
        let spec = home.join("specifications").join(format!("{leaf}.gemspec"));

        // The shared copy becomes the patched build.
        let uri = server.uri();
        let rubygems = format!("{uri}/upstream");
        let env = [
            ("PATH", bin_dir.to_str().unwrap()),
            ("SOCKET_RUBYGEMS_URL", rubygems.as_str()),
        ];
        let (code, _, stderr) = common::run_with_env(
            &proj,
            &scan_args(&proj, &uri, &["--json", "--gem-refresh-shared"]),
            &env,
        );
        assert_eq!(code, 0, "{case}: {stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{case}: premise");
        std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
        let held_before = snapshot(&home);

        let mut args = unwind.to_vec();
        args.extend([
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ]);
        if json {
            args.push("--json");
        }
        let (code, stdout, stderr) = common::run_with_env(&proj, &args, &env);
        assert_eq!(code, 0, "{case}:\n{stdout}\n{stderr}");
        let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        assert!(!lock.contains("/patch-registry/"), "{case}:\n{lock}");
        assert!(
            snapshot(&home) == held_before,
            "{case}: the shared gem home is left alone"
        );

        let remove_files = format!("{} {}", shell_word(&spec), shell_word(&cache));
        let warning = if json {
            let env = common::parse_json_envelope(&stdout);
            let details = details_with_code(&env, "upstream_gem_stale_install");
            assert_eq!(details.len(), 1, "{case}: {env}");
            // rollback's run-level advisory defers to the gem warning.
            if unwind[0] == "rollback" {
                let reinstall = details_with_code(&env, "reinstall_required");
                assert_eq!(reinstall.len(), 1, "{case}: {env}");
                assert!(
                    reinstall[0].contains("`bundle install` keeps an installed gem"),
                    "{case}: {}",
                    reinstall[0]
                );
            }
            assert!(
                details[0].contains(&format!(
                    "remove {}, {} and run `bundle install`",
                    spec.display(),
                    cache.display()
                )),
                "{case}: {}",
                details[0]
            );
            details[0].clone()
        } else {
            assert_eq!(
                stderr.matches("still holds the patched build").count(),
                1,
                "{case}: one warning:\n{stderr}"
            );
            assert!(
                stderr.contains(&format!("run `rm -f {remove_files} && bundle install`")),
                "{case}: the remedy as a command:\n{stderr}"
            );
            if unwind[0] == "rollback" {
                assert!(
                    stdout.contains("1 unwired package keeps its patched bytes")
                        && stdout.contains("`bundle install` keeps")
                        && !stdout.contains("package-manager install."),
                    "{case}: the note defers to the gem warning:\n{stdout}"
                );
            }
            stderr.clone()
        };
        assert!(
            warning.contains("bundle config set --local path vendor/bundle && bundle install"),
            "{case}: {warning}"
        );
        assert!(
            !warning.contains("--gem-refresh-shared") && !warning.to_lowercase().contains("re-run"),
            "{case}: a second unwind has nothing to unwind: {warning}"
        );

        // Why no re-run is named: the wiring is gone.
        let mut again = args.clone();
        again.push("--gem-refresh-shared");
        let (code, stdout, stderr) = common::run_with_env(&proj, &again, &env);
        assert_eq!(code, 1, "{case}: premise:\n{stdout}\n{stderr}");
        let nothing = match (json, unwind[0]) {
            (true, _) => "\"status\": \"error\"",
            (false, "rollback") => "nothing to roll back",
            (false, _) => "nothing to remove",
        };
        assert!(
            format!("{stdout}{stderr}").contains(nothing),
            "{case}: premise: a second unwind finds nothing:\n{stdout}\n{stderr}"
        );
        assert!(snapshot(&home) == held_before, "{case}");
    }
}

/// A registry that is refused (plain http, and not this machine) is not
/// asked what the upstream gem is. `rollback` still puts the lock back,
/// leaves the installed copy as it is, and says so: the copy is reported as
/// one it could not check, with the reason, not passed over in silence
/// while it still holds the patched build.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_reports_the_copy_a_refused_registry_left_unchecked() {
    refused_registry_leaves_the_copy_reported(true).await;
}

/// The same with the copy's archive gone from the home's cache (a pruned
/// `cache/`, as slim images have). With nothing to judge the copy by it is
/// still reported, not passed over.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_reports_an_unchecked_copy_whose_cached_archive_is_gone() {
    refused_registry_leaves_the_copy_reported(false).await;
}

async fn refused_registry_leaves_the_copy_reported(cached_archive: bool) {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let leaf = format!("{DEP}-{DEP_VERSION}");
    let cache = home.join("cache").join(format!("{leaf}.gem"));

    let uri = server.uri();
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "scan refreshed it");
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
    let asked_before = server.received_requests().await.unwrap().len();
    if !cached_archive {
        std::fs::remove_file(&cache).unwrap();
    }

    // Refused before any request: nothing is looked up or sent.
    const REFUSED: &str = "http://gemstash.example.test:9292";
    let args = [
        "rollback",
        PURL,
        "--cwd",
        proj.to_str().unwrap(),
        "--api-url",
        uri.as_str(),
        "--org",
        ORG,
        "--api-token",
        "fake",
        "--patch-server-url",
        uri.as_str(),
        "--json",
    ];
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &args, &[("SOCKET_RUBYGEMS_URL", REFUSED)]);
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    assert!(
        !lock.contains("/patch-registry/"),
        "the lock is back on upstream:\n{lock}"
    );
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "left as it is");
    if cached_archive {
        assert_eq!(std::fs::read(&cache).unwrap(), patched);
    }
    assert!(
        warnings_with_code(&env, "upstream_gem_install_refreshed").is_empty(),
        "{env}"
    );
    let unchecked = warnings_with_code(&env, "upstream_gem_stale_install");
    assert_eq!(unchecked.len(), 1, "the copy is reported: {env}");
    for needle in [
        PURL,
        "could not be checked against the upstream gem",
        "`http://gemstash.example.test:9292` is not an https URL",
        "set it to an https URL",
        "it still holds the patched build",
        "run `bundle install`",
        gem_dir.to_str().unwrap(),
    ] {
        assert!(
            unchecked[0].contains(needle),
            "missing {needle:?}: {}",
            unchecked[0]
        );
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        asked_before,
        "the rollback asked a registry"
    );
}

/// The same for an archive left without its gem dir: with no upstream
/// sha256 to check it against, `rollback` leaves it and names it, with the
/// files to remove, and does not pass over it in silence.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_reports_an_unchecked_archive_left_without_its_gem_dir() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let (_, archive, spec) = leave_archive_without_gem_dir(&project_home(&proj));

    let uri = server.uri();
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(std::fs::read(&archive).unwrap(), patched);
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();

    const REFUSED: &str = "http://gemstash.example.test:9292";
    let args = [
        "rollback",
        PURL,
        "--cwd",
        proj.to_str().unwrap(),
        "--api-url",
        uri.as_str(),
        "--org",
        ORG,
        "--api-token",
        "fake",
        "--patch-server-url",
        uri.as_str(),
        "--json",
    ];
    let (code, stdout, stderr) =
        common::run_with_env(&proj, &args, &[("SOCKET_RUBYGEMS_URL", REFUSED)]);
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert_eq!(std::fs::read(&archive).unwrap(), patched, "left as it is");
    let unchecked = warnings_with_code(&env, "upstream_gem_stale_install");
    assert_eq!(unchecked.len(), 1, "the archive is reported: {env}");
    for needle in [
        PURL,
        "with no gem directory could not be checked against the upstream gem",
        "`http://gemstash.example.test:9292` is not an https URL",
        "run `bundle install`",
        archive.to_str().unwrap(),
        spec.to_str().unwrap(),
    ] {
        assert!(
            unchecked[0].contains(needle),
            "missing {needle:?}: {}",
            unchecked[0]
        );
    }
}

/// The commands that unwind a hosted gem.
const HOSTED_UNWINDS: [&[&str]; 2] = [&["rollback", "--yes"], &["remove", PURL, "--yes"]];

/// A project whose gem a hosted scan pinned, with the lock as `bundle
/// install` leaves it, in a gem home that has no `cache/` dir (Bundler
/// 4.1's `prune` setting, the `rm -rf "${BUNDLE_PATH}"/ruby/*/cache` of the
/// Dockerfile Rails generates, `gem cleanup`). With `refreshed` the scan
/// replaced the installed copy with the patched build; without, it was told
/// not to (`--no-gem-install-refresh`) and the copy is still the upstream
/// one. Returns the installed gem dir and the gem home.
async fn hosted_with_pruned_home_cache(
    server: &MockServer,
    proj: &Path,
    refreshed: bool,
) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(proj).unwrap();
    write_manifest_pair(proj);
    let home = project_home(proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let uri = server.uri();
    let flags: &[&str] = if refreshed {
        &["--json"]
    } else {
        &["--json", "--no-gem-install-refresh"]
    };
    let (code, _, stderr) = common::run_with_env(proj, &scan_args(proj, &uri, flags), &[]);
    assert_eq!(code, 0, "{stderr}");
    let expected = if refreshed { PATCHED_LIB } else { UPSTREAM_LIB };
    assert_eq!(installed_lib(&gem_dir), expected, "premise");
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
    std::fs::remove_dir_all(home.join("cache")).unwrap();
    (gem_dir, home)
}

/// Every `detail` (a warning's) or `reason` (an event's) that `--json`
/// output carries under `code`, wherever the command puts it.
fn details_with_code(env: &serde_json::Value, code: &str) -> Vec<String> {
    fn walk(value: &serde_json::Value, code: &str, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if map
                    .get("code")
                    .or(map.get("errorCode"))
                    .and_then(|c| c.as_str())
                    == Some(code)
                {
                    let detail = map.get("detail").or(map.get("reason"));
                    out.push(
                        detail
                            .and_then(|d| d.as_str())
                            .unwrap_or_default()
                            .to_string(),
                    );
                }
                map.values().for_each(|v| walk(v, code, out));
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, code, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(env, code, &mut out);
    out
}

/// #2092: a gem home with no `cache/` dir has no archive to judge the
/// installed copy by. The hosted unwind judges it by the pin's patch record
/// instead, as the scan does in that home, and puts the upstream gem back:
/// otherwise the app keeps loading the patch under the restored lock, and
/// no later `bundle install` changes that.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_restores_an_install_whose_home_cache_was_pruned() {
    for command in HOSTED_UNWINDS {
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        serve_upstream_gem(&server, &upstream).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, home) = hosted_with_pruned_home_cache(&server, &proj, true).await;
        let views_before = view_requests(&server).await;

        let mut args = command.to_vec();
        args.push("--json");
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("{command:?}: not JSON: {e}\n{stdout}\n{stderr}"));
        assert_eq!(code, 0, "{command:?}: {env}\n{stderr}");
        let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        assert!(!lock.contains("/patch-registry/"), "{command:?}:\n{lock}");
        assert_eq!(
            installed_lib(&gem_dir),
            UPSTREAM_LIB,
            "{command:?}: the upstream gem is back: {env}"
        );
        assert_eq!(
            details_with_code(&env, "upstream_gem_install_refreshed").len(),
            1,
            "{command:?}: {env}"
        );
        assert!(
            details_with_code(&env, "upstream_gem_stale_install").is_empty(),
            "{command:?}: nothing is left on the patched build: {env}"
        );
        assert!(
            !home.join("cache").exists(),
            "{command:?}: a pruned cache dir is not created"
        );
        assert_eq!(
            view_requests(&server).await - views_before,
            1,
            "{command:?}: one patch record, for that pin"
        );
    }
}

/// The same in a human run: the refresh is a progress line, and the gem is
/// not counted among the packages that keep their patched bytes.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_reports_the_pruned_home_refresh_in_a_human_run() {
    let server = MockServer::start().await;
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    serve_upstream_gem(&server, &upstream).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let (gem_dir, _) = hosted_with_pruned_home_cache(&server, &proj, true).await;

    // A dry run says what it would do and changes nothing.
    let would = format!(
        "Would replace the installed copy of 1 gem with the upstream build: {DEP} {DEP_VERSION}."
    );
    let (code, stdout, stderr) =
        unwind_run(&proj, &server.uri(), &["rollback", "--yes", "--dry-run"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains(&would), "{stdout}\n{stderr}");
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);

    let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &["rollback", "--yes"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "{stdout}\n{stderr}");
    assert!(
        stdout.contains(&format!(
            "Replaced the installed copy of 1 gem with the upstream build: {DEP} {DEP_VERSION}."
        )),
        "{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("patched bytes") && !stderr.contains("still"),
        "nothing is left to reinstall:\n{stdout}\n{stderr}"
    );
}

/// #2092: when no patch record can be had for such a copy (the API fails),
/// nothing tells it from the patched build. It is left as it is and named
/// as a copy that could not be checked, with the reason and the files to
/// remove: never passed over in silence.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_names_a_pruned_home_install_no_record_can_judge() {
    let server = MockServer::start().await;
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    // The view answers 500.
    mount_api_for(&server, Some(0), &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    serve_upstream_gem(&server, &upstream).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let (gem_dir, home) = hosted_with_pruned_home_cache(&server, &proj, true).await;
    let before = snapshot(&home);
    let asked_before = server.received_requests().await.unwrap().len();

    let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &["rollback", "--yes", "--json"]);
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert_eq!(snapshot(&home), before, "left as it is");
    assert!(
        details_with_code(&env, "upstream_gem_install_refreshed").is_empty(),
        "{env}"
    );
    assert!(
        gem_downloads_since(&server, asked_before).await.is_empty(),
        "no gem was downloaded for a copy nothing judged"
    );
    let unchecked = details_with_code(&env, "upstream_gem_stale_install");
    assert_eq!(unchecked.len(), 1, "the copy is reported: {env}");
    let spec = home
        .join("specifications")
        .join(format!("{DEP}-{DEP_VERSION}.gemspec"));
    for needle in [
        PURL,
        "could not be checked against the upstream gem",
        "its gem home has no archive of it and its patch record could not be fetched",
        "it still holds the patched build",
        "run `bundle install`",
        gem_dir.to_str().unwrap(),
        spec.to_str().unwrap(),
    ] {
        assert!(
            unchecked[0].contains(needle),
            "missing {needle:?}: {}",
            unchecked[0]
        );
    }

    // A human run counts it apart, in one warning.
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    hosted_with_pruned_home_cache(&server, &proj, true).await;
    let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &["rollback", "--yes"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stderr.contains("1 gem on disk could not be checked")
            && stderr.contains("its patch record could not be fetched"),
        "{stdout}\n{stderr}"
    );
}

/// #2092 where nothing proves the upstream gem's sha256 (a lock without
/// `CHECKSUMS`, with `--offline` or a registry that does not answer): the
/// copy cannot be replaced, but it is not passed over. Offline no record is
/// fetched and the copy is named as one that could not be checked; with the
/// API in reach the record proves it patched and it is named as stale.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_names_a_pruned_home_install_with_no_upstream_sha256() {
    for (offline, needles) in [
        (
            true,
            [
                "could not be checked against the upstream gem",
                "`--offline` is set, so its patch record was not fetched",
            ],
        ),
        (
            false,
            [
                "its patched install at",
                "nothing pins the sha256 of the upstream gem",
            ],
        ),
    ] {
        let server = MockServer::start().await;
        let patched = real_gem(PATCHED_LIB);
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        // No rubygems.org stand-in: the compact index is a 404.
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, home) = hosted_with_pruned_home_cache(&server, &proj, true).await;
        let before = snapshot(&home);
        let views_before = view_requests(&server).await;

        let mut args = vec!["rollback", "--yes", "--json"];
        if offline {
            args.push("--offline");
        }
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("offline={offline}: not JSON: {e}\n{stdout}\n{stderr}"));
        assert_eq!(code, 0, "offline={offline}: {env}\n{stderr}");
        assert_eq!(snapshot(&home), before, "offline={offline}: left as it is");
        let left = details_with_code(&env, "upstream_gem_stale_install");
        assert_eq!(left.len(), 1, "offline={offline}: reported: {env}");
        for needle in
            needles
                .into_iter()
                .chain([PURL, "run `bundle install`", gem_dir.to_str().unwrap()])
        {
            assert!(
                left[0].contains(needle),
                "offline={offline}: missing {needle:?}: {}",
                left[0]
            );
        }
        assert_eq!(
            view_requests(&server).await - views_before,
            usize::from(!offline),
            "offline={offline}: an offline run fetches no record"
        );
    }
}

/// The record judges, it does not assume: an installed copy that is still
/// the upstream gem (the scan was told not to refresh it) is left alone in
/// a home with no `cache/` dir too, with no warning and no gem download.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_leaves_an_upstream_install_in_a_pruned_home_alone() {
    let server = MockServer::start().await;
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    serve_upstream_gem(&server, &upstream).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let (_, home) = hosted_with_pruned_home_cache(&server, &proj, false).await;
    let before = snapshot(&home);
    let asked_before = server.received_requests().await.unwrap().len();

    let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &["rollback", "--yes", "--json"]);
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert_eq!(snapshot(&home), before, "nothing changed");
    assert!(
        details_with_code(&env, "upstream_gem_install_refreshed").is_empty()
            && details_with_code(&env, "upstream_gem_stale_install").is_empty(),
        "{env}"
    );
    assert!(
        gem_downloads_since(&server, asked_before).await.is_empty(),
        "no gem was downloaded"
    );
}

/// A project whose `Gemfile` names a private gem mirror as its source
/// (`source "<mirror>"`), so the lock resolves the gem from that remote,
/// with the gem installed from it. `checksum` is the sha256 the lock's
/// `CHECKSUMS` section pins for the gem (Bundler 2.6 and later); `None`
/// writes a lock without the section. Returns the installed gem dir.
fn mirror_project(proj: &Path, mirror: &str, checksum: Option<&str>) -> PathBuf {
    std::fs::create_dir_all(proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        format!("source \"{mirror}\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n"),
    )
    .unwrap();
    let checksums = checksum
        .map(|sha| format!("CHECKSUMS\n  {DEP} ({DEP_VERSION}) sha256={sha}\n\n"))
        .unwrap_or_default();
    std::fs::write(
        proj.join("Gemfile.lock"),
        format!(
            "GEM\n  remote: {mirror}/\n  specs:\n    {DEP} ({DEP_VERSION})\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  {DEP} (= {DEP_VERSION})\n\n\
             {checksums}BUNDLED WITH\n   2.6.9\n"
        ),
    )
    .unwrap();
    install_real_gem(&project_home(proj), UPSTREAM_LIB)
}

/// #2230: a hosted gem the lock resolves from a private mirror, under a
/// lock without `CHECKSUMS`. The unwind restores the pair, and nothing
/// gives the upstream gem's sha256, so the patched archive in the gem home
/// says nothing about the installed copy. The copy is judged by the pin's
/// patch record like one with no archive: the patched build the scan put
/// there is named with the files to remove (`bundle install` and `bundle
/// pristine` keep it otherwise), and offline it is named as a copy that
/// could not be checked. Neither is passed over in silence.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_names_a_patched_install_from_a_mirror_without_checksums() {
    const MIRROR: &str = "https://gems.example.test";
    for (offline, needles) in [
        (false, ["its patched install at", "run `bundle install`"]),
        (
            true,
            [
                "could not be checked against the upstream gem",
                "nothing gives the sha256 of its upstream gem and `--offline` is set, so its \
                 patch record was not fetched",
            ],
        ),
    ] {
        let server = MockServer::start().await;
        let patched = real_gem(PATCHED_LIB);
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let gem_dir = mirror_project(&proj, MIRROR, None);
        // The project commits its bundler cache.
        let committed = proj
            .join("vendor")
            .join("cache")
            .join(format!("{DEP}-{DEP_VERSION}.gem"));
        std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
        std::fs::write(&committed, real_gem(UPSTREAM_LIB)).unwrap();
        let pair = |name: &str| std::fs::read_to_string(proj.join(name)).unwrap();
        let (gemfile, lock) = (pair("Gemfile"), pair("Gemfile.lock"));
        let uri = server.uri();
        let (code, _, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "premise: refreshed");
        let home = project_home(&proj);
        let before = snapshot(&home);
        let asked_before = server.received_requests().await.unwrap().len();

        let mut args = vec!["rollback", "--yes", "--json"];
        if offline {
            args.push("--offline");
        }
        let (code, stdout, stderr) = unwind_run(&proj, &uri, &args);
        let env: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("offline={offline}: not JSON: {e}\n{stdout}\n{stderr}"));
        assert_eq!(code, 0, "offline={offline}: {env}\n{stderr}");
        assert_eq!(pair("Gemfile"), gemfile, "offline={offline}");
        assert_eq!(pair("Gemfile.lock"), lock, "offline={offline}");
        assert_eq!(snapshot(&home), before, "offline={offline}: left as it is");
        let left = details_with_code(&env, "upstream_gem_stale_install");
        assert_eq!(left.len(), 1, "offline={offline}: reported: {env}");
        for needle in needles.into_iter().chain([PURL, gem_dir.to_str().unwrap()]) {
            assert!(
                left[0].contains(needle),
                "offline={offline}: missing {needle:?}: {}",
                left[0]
            );
        }
        // The archive in Bundler's cache dir is named too, as one nothing
        // could check: the registry is not asked about another remote's gem.
        let cached = details_with_code(&env, "upstream_gem_stale_cache");
        assert_eq!(cached.len(), 1, "offline={offline}: {env}");
        assert!(
            cached[0].contains(committed.to_str().unwrap())
                && cached[0].contains("could not be checked against the upstream sha256"),
            "offline={offline}: {}",
            cached[0]
        );
        let asked_registry = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .skip(asked_before)
            .any(|request| request.url.path().starts_with("/upstream/"));
        assert!(
            !asked_registry,
            "offline={offline}: rubygems.org is not asked about another remote's gem"
        );
    }
}

/// The record judges, it does not assume (#2230): an installed copy from a
/// private mirror that is still the upstream gem (the scan was told not to
/// refresh it) gets no warning after the unwind.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_leaves_an_upstream_install_from_a_mirror_alone() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let gem_dir = mirror_project(&proj, "https://gems.example.test", None);
    let uri = server.uri();
    let flags = ["--json", "--no-gem-install-refresh"];
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &flags), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "premise");

    let (code, stdout, stderr) = unwind_run(&proj, &uri, &["rollback", "--yes", "--json"]);
    let env: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert!(
        details_with_code(&env, "upstream_gem_stale_install").is_empty(),
        "{env}"
    );
}

/// #2230: on a lock with `CHECKSUMS`, a hosted gem from a private mirror
/// can be unwound. The restore reads the gem's upstream sha256 from the
/// mirror's own compact index when `SOCKET_RUBYGEMS_URL` names that
/// server: the pair is the pre-scan pair byte for byte and the installed
/// copy is the upstream gem again. Without the setting the unwind refuses,
/// changes nothing and names the setting.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_restores_a_mirror_gem_when_the_registry_setting_names_the_mirror() {
    for command in HOSTED_UNWINDS {
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        // The mirror: the mock's `/upstream` tree.
        serve_upstream_gem(&server, &upstream).await;
        let uri = server.uri();
        let mirror = format!("{uri}/upstream");
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let gem_dir = mirror_project(&proj, &mirror, Some(&sha256_of(&upstream)));
        let pair = |name: &str| std::fs::read_to_string(proj.join(name)).unwrap();
        let (gemfile, lock) = (pair("Gemfile"), pair("Gemfile.lock"));
        let (code, _, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "premise: refreshed");
        let (hosted_gemfile, hosted_lock) = (pair("Gemfile"), pair("Gemfile.lock"));
        assert!(hosted_lock.contains("/patch-registry/"), "{hosted_lock}");

        // rubygems.org (here: another stand-in) is not the lock's remote.
        let mut args = command.to_vec();
        args.push("--json");
        let elsewhere = format!("{uri}/elsewhere");
        let (code, stdout, stderr) = unwind_run_with_registry(&proj, &uri, &args, &elsewhere);
        assert_ne!(code, 0, "{command:?}: {stdout}\n{stderr}");
        let said = format!("{stdout}\n{stderr}");
        for needle in [
            "is not rubygems.org",
            &format!("`SOCKET_RUBYGEMS_URL={mirror}`"),
            "git checkout -- Gemfile Gemfile.lock",
        ] {
            assert!(
                said.contains(needle),
                "{command:?}: missing {needle:?}: {said}"
            );
        }
        assert_eq!(pair("Gemfile"), hosted_gemfile, "{command:?}: refused");
        assert_eq!(pair("Gemfile.lock"), hosted_lock, "{command:?}: refused");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{command:?}: refused");

        // The setting names the mirror: the remedy the refusal gave.
        let (code, stdout, stderr) = unwind_run_with_registry(&proj, &uri, &args, &mirror);
        let env: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("{command:?}: not JSON: {e}\n{stdout}\n{stderr}"));
        assert_eq!(code, 0, "{command:?}: {env}\n{stderr}");
        assert_eq!(pair("Gemfile"), gemfile, "{command:?}");
        assert_eq!(pair("Gemfile.lock"), lock, "{command:?}");
        assert_eq!(
            installed_lib(&gem_dir),
            UPSTREAM_LIB,
            "{command:?}: the upstream gem is back: {env}"
        );
        assert!(
            details_with_code(&env, "upstream_gem_stale_install").is_empty(),
            "{command:?}: nothing is left on the patched build: {env}"
        );
    }
}

/// #2285: a mirror built with `gem generate_index` writes the sha256 in
/// its compact index as base64, which Bundler reads and pins as hex in
/// `CHECKSUMS`. With `SOCKET_RUBYGEMS_URL` naming such a mirror the
/// unwind restores the pair byte for byte and puts the upstream gem back.
/// (The URL-safe alphabet Bundler also reads is covered where the digest
/// is parsed, in the core crate's unit tests.)
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_restores_a_mirror_gem_whose_index_checksum_is_base64() {
    use base64::Engine as _;
    use sha2::Digest as _;
    for command in HOSTED_UNWINDS {
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        let digest =
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(&upstream));
        assert_eq!(digest.len(), 44, "premise: 43 digits and one `=`");
        serve_upstream_gem_indexed_as(&server, &upstream, &digest).await;
        let uri = server.uri();
        let mirror = format!("{uri}/upstream");
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let gem_dir = mirror_project(&proj, &mirror, Some(&sha256_of(&upstream)));
        let pair = |name: &str| std::fs::read_to_string(proj.join(name)).unwrap();
        let (gemfile, lock) = (pair("Gemfile"), pair("Gemfile.lock"));
        let (code, _, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        assert_eq!(code, 0, "{command:?}: {stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "premise: refreshed");
        assert!(
            pair("Gemfile.lock").contains("/patch-registry/"),
            "{command:?}"
        );

        let mut args = command.to_vec();
        args.push("--json");
        let (code, stdout, stderr) = unwind_run_with_registry(&proj, &uri, &args, &mirror);
        let env: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("{command:?}: not JSON: {e}\n{stdout}\n{stderr}"));
        assert_eq!(code, 0, "{command:?}: {env}\n{stderr}");
        assert_eq!(pair("Gemfile"), gemfile, "{command:?}");
        assert_eq!(pair("Gemfile.lock"), lock, "{command:?}");
        assert_eq!(
            installed_lib(&gem_dir),
            UPSTREAM_LIB,
            "{command:?}: the upstream gem is back: {env}"
        );
        assert!(
            details_with_code(&env, "upstream_gem_stale_install").is_empty(),
            "{command:?}: nothing is left on the patched build: {env}"
        );
    }
}

/// The vendored half of the patch API for the fixture's patch: the grant
/// names the patched `.gem` and the stub gemspec a path source loads, each
/// with its sha512, beside the hosted registry override. Priority 1, so it
/// answers `patches/package` in place of [`mount_api_for`]'s hosted-only
/// grant.
async fn mount_vendored_grant(server: &MockServer, patched: &[u8]) {
    mount_vendored_grant_of(server, UUID, patched).await;
}

/// [`mount_vendored_grant`] for the patch `uuid`.
async fn mount_vendored_grant_of(server: &MockServer, uuid: &str, patched: &[u8]) {
    use base64::Engine as _;
    use sha2::Digest as _;
    let sri = |bytes: &[u8]| {
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(bytes))
        )
    };
    let stub = format!(
        "Gem::Specification.new do |s|\n  s.name = \"{DEP}\".freeze\n  s.version = \
         \"{DEP_VERSION}\".freeze\n  s.authors = [\"e2e\".freeze]\n  s.summary = \
         \"fixture\".freeze\n  s.files = [\"lib/stale_probe_gem.rb\".freeze]\n  s.require_paths \
         = [\"lib\".freeze]\nend\n"
    )
    .into_bytes();
    let leaf = format!("{DEP}-{DEP_VERSION}");
    let base = format!("/artifacts/{uuid}");
    let gem_url = format!("{}{base}/{leaf}.gem", server.uri());
    let stub_url = format!("{}{base}/{leaf}.gemspec", server.uri());
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/package")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": {
                uuid: {
                    "status": "granted",
                    "url": gem_url,
                    "purl": PURL,
                    "artifacts": [
                        { "kind": "tarball", "url": gem_url,
                          "integrity": { "sha512": sri(patched), "sha256": sha256_of(patched) } },
                        { "kind": "gem-stub-gemspec", "url": stub_url,
                          "integrity": { "sha512": sri(&stub) } }
                    ],
                    "registryOverride": {
                        "kind": "rubygems-compact-index",
                        "indexUrl": format!("{}/patch-registry/gem/{TOKEN}/{uuid}/", server.uri()),
                        "identifiers": {
                            "name": DEP,
                            "version": DEP_VERSION,
                            "gemChecksumSha256": sha256_of(patched),
                        }
                    }
                }
            }
        })))
        .with_priority(1)
        .mount(server)
        .await;
    for (file, bytes) in [
        (format!("{leaf}.gem"), patched.to_vec()),
        (format!("{leaf}.gemspec"), stub),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("{base}/{file}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
            .mount(server)
            .await;
    }
}

/// Every regular file under `dir`, relative, with its bytes.
fn snapshot(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    std::fs::read(&path).unwrap(),
                );
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// A hosted → vendored takeover (`get --mode vendored`, `scan --mode
/// vendored`, and plain `vendor`, which ejects the lock's hosted pins) puts
/// the gem back on its upstream entry only on its way to the `path:`
/// source, which is what Bundler loads from then on. The gems
/// Bundler already holds are unused leftovers: the takeover must not
/// refresh them (the patched installed copy would become an unpatched one
/// that `vex` then reports against the vendored artifact) and must download
/// no gem for them (vendored mode needs no registry). The installed gem,
/// its cached archive and the cache-dir archive stay byte-identical, and
/// the takeover's own advisory about the cache-dir archive is unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_is_not_run_by_a_hosted_to_vendored_takeover() {
    let takeovers: [&[&str]; 3] = [
        &["get", UUID, "--mode", "vendored"],
        &["scan", "--mode", "vendored"],
        &["vendor"],
    ];
    for takeover in takeovers {
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        // Everything a refresh back to upstream would need is there to use.
        serve_upstream_gem(&server, &upstream).await;
        mount_vendored_grant(&server, &patched).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let home = project_home(&proj);
        let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
        let leaf = format!("{DEP}-{DEP_VERSION}");
        let committed = proj
            .join("vendor")
            .join("cache")
            .join(format!("{leaf}.gem"));
        std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
        std::fs::write(&committed, &upstream).unwrap();

        // The hosted state: the scan pins the gem and refreshes the
        // project's copies; the lock is then as `bundle install` leaves it.
        let uri = server.uri();
        let (code, _, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        assert_eq!(code, 0, "{takeover:?}: hosted scan:\n{stderr}");
        std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
        assert_eq!(
            installed_lib(&gem_dir),
            PATCHED_LIB,
            "{takeover:?}: premise"
        );
        assert_eq!(
            std::fs::read(&committed).unwrap(),
            patched,
            "{takeover:?}: premise"
        );
        let held_before = (snapshot(&home), snapshot(committed.parent().unwrap()));
        let requests_before = server.received_requests().await.unwrap_or_default().len();

        let rubygems = format!("{uri}/upstream");
        let mut args = takeover.to_vec();
        args.extend([
            "--yes",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ]);
        let (code, stdout, stderr) =
            common::run_with_env(&proj, &args, &[("SOCKET_RUBYGEMS_URL", rubygems.as_str())]);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{takeover:?}: {env}\nstderr:\n{stderr}");
        let gemfile = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
        assert!(
            gemfile.contains(".socket/vendor/gem/") && !gemfile.contains("/patch-registry/"),
            "{takeover:?}: the takeover vendored the gem:\n{gemfile}"
        );

        assert!(
            (snapshot(&home), snapshot(committed.parent().unwrap())) == held_before,
            "{takeover:?}: the takeover changed a gem Bundler already held: {env}"
        );
        let fetched: Vec<String> = server.received_requests().await.unwrap_or_default()
            [requests_before..]
            .iter()
            .map(|r| r.url.path().to_string())
            .filter(|path| path.contains("/gems/"))
            .collect();
        assert!(
            fetched.is_empty(),
            "{takeover:?}: the takeover downloaded a gem for the installed copies: {fetched:?}"
        );
        let text = env.to_string();
        for code in [
            "upstream_gem_install_refreshed",
            "upstream_gem_stale_install",
            "redirect_gem_install_refreshed",
            "redirect_gem_stale_install",
        ] {
            assert!(!text.contains(code), "{takeover:?}: {code} in {env}");
        }
        // The takeover's own advisory about the patched cache-dir archive,
        // as it always was: the per-package takeover's event says the
        // vendored copy shadows it for now, the eject passes on its
        // restore's warning.
        let archive = committed.display().to_string();
        if takeover == ["vendor"] {
            let details = warnings_with_code(&env, "upstream_gem_stale_cache");
            assert!(
                details.len() == 1 && details[0].contains(&archive),
                "{takeover:?}: the eject names the archive: {env}"
            );
        } else {
            let notice = env["events"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|e| e["errorCode"] == "upstream_gem_stale_cache")
                .unwrap_or_else(|| panic!("{takeover:?}: the takeover names the archive: {env}"));
            assert!(
                notice["reason"].as_str().is_some_and(|r| {
                    r.contains("while the gem stays vendored") && r.contains(&archive)
                }),
                "{takeover:?}: {notice}"
            );
        }
    }
}

/// A project whose gem went hosted, then vendored: the hosted scan
/// replaced the project's installed copy and its gem-home archive with the
/// patched build, and the takeover (`scan --mode vendored`) left them
/// alone. Returns the installed gem dir and that archive.
async fn hosted_then_vendored(server: &MockServer, proj: &Path) -> (PathBuf, PathBuf) {
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(server, None, &sha256_of(&patched)).await;
    serve_patched_gem(server, patched.clone()).await;
    serve_upstream_gem(server, &upstream).await;
    mount_vendored_grant(server, &patched).await;
    std::fs::create_dir_all(proj).unwrap();
    write_manifest_pair(proj);
    let home = project_home(proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let archive = home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"));

    let uri = server.uri();
    let (code, _, stderr) = common::run_with_env(proj, &scan_args(proj, &uri, &["--json"]), &[]);
    assert_eq!(code, 0, "hosted scan:\n{stderr}");
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
    let (code, stdout, stderr) = unwind_run(
        proj,
        &uri,
        &["scan", "--mode", "vendored", "--yes", "--json"],
    );
    assert_eq!(code, 0, "takeover:\n{stdout}\n{stderr}");
    let gemfile = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
    assert!(
        gemfile.contains(".socket/vendor/gem/"),
        "premise:\n{gemfile}"
    );
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "premise");
    assert_eq!(std::fs::read(&archive).unwrap(), patched, "premise");
    (gem_dir, archive)
}

/// Run `args` in `proj` against the mock API, with rubygems.org's stand-in.
fn unwind_run(proj: &Path, uri: &str, args: &[&str]) -> (i32, String, String) {
    unwind_run_with_registry(proj, uri, args, &format!("{uri}/upstream"))
}

/// [`unwind_run`], with `rubygems` as the gem registry (`SOCKET_RUBYGEMS_URL`).
fn unwind_run_with_registry(
    proj: &Path,
    uri: &str,
    args: &[&str],
    rubygems: &str,
) -> (i32, String, String) {
    let mut args = args.to_vec();
    args.extend([
        "--cwd",
        proj.to_str().unwrap(),
        "--api-url",
        uri,
        "--org",
        ORG,
        "--api-token",
        "fake",
        "--patch-server-url",
        uri,
    ]);
    common::run_with_env(proj, &args, &[("SOCKET_RUBYGEMS_URL", rubygems)])
}

/// The commands that unwind a vendored gem.
const VENDORED_UNWINDS: [&[&str]; 3] = [
    &["rollback", "--yes"],
    &["remove", PURL, "--yes"],
    &["vendor", "--revert", "--yes"],
];

/// #2083: once a vendored gem is unwound, Bundler loads the installed copy
/// again. If a hosted scan made that copy the patched build before the
/// gem was vendored, the unwind puts the upstream gem back, as the hosted
/// unwind does: otherwise the app keeps running the patch under an
/// upstream lock, and `bundle pristine` fails on the upstream checksum.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_restores_an_install_a_hosted_scan_patched() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = hosted_then_vendored(&server, &proj).await;

        let mut args = unwind.to_vec();
        args.push("--json");
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{unwind:?}: {env}\nstderr:\n{stderr}");
        let pair = format!(
            "{}{}",
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap()
        );
        assert!(
            !pair.contains(".socket/vendor/") && !pair.contains("/patch-registry/"),
            "{unwind:?}: the gem is back on its upstream entry:\n{pair}"
        );
        assert_eq!(
            installed_lib(&gem_dir),
            UPSTREAM_LIB,
            "{unwind:?}: the installed copy is the upstream build again: {env}"
        );
        assert_eq!(
            std::fs::read(&archive).unwrap(),
            real_gem(UPSTREAM_LIB),
            "{unwind:?}: so is the archive `bundle pristine` reinstalls from: {env}"
        );
        let text = env.to_string();
        assert!(
            text.contains("upstream_gem_install_refreshed")
                && !text.contains("upstream_gem_stale_install"),
            "{unwind:?}: {env}"
        );
        // Nothing of the gem is left on its patched build (#2214).
        assert!(
            details_with_code(&env, "reinstall_required").is_empty(),
            "{unwind:?}: {env}"
        );
    }
}

/// Retaining a copy for the inactive pair does not keep the active
/// install patched. Check it against the selected lock in either spelling.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_refreshes_the_selected_pair_while_keeping_a_shared_copy() {
    for manifest in ["Gemfile", "gems.rb"] {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = hosted_then_vendored(&server, &proj).await;
        let cache = proj
            .join("vendor/cache")
            .join(format!("{DEP}-{DEP_VERSION}.gem"));
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::copy(&archive, &cache).unwrap();
        std::fs::create_dir_all(proj.join(".bundle")).unwrap();
        std::fs::write(
            proj.join(".bundle/config"),
            format!("BUNDLE_GEMFILE: {manifest}\n"),
        )
        .unwrap();
        for (from, to) in [("Gemfile", "gems.rb"), ("Gemfile.lock", "gems.locked")] {
            std::fs::copy(proj.join(from), proj.join(to)).unwrap();
        }
        let inactive = if manifest == "Gemfile" {
            "gems.rb"
        } else {
            "Gemfile"
        };
        let read = |file: &str| std::fs::read_to_string(proj.join(file)).unwrap();
        let before = read(inactive);
        let ledger = read(".socket/vendor/state.json");
        for dry in [true, false] {
            let mut args = vec!["vendor", "--revert", "--yes", "--json"];
            if dry {
                args.push("--dry-run");
            }
            let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
            assert_eq!(code, 0, "{stdout}\n{stderr}");
            assert!(stdout.contains("vendor_revert_kept"), "{stdout}");
            assert_eq!(
                stdout.contains("upstream_gem_stale_cache"),
                !dry,
                "{stdout}"
            );
            assert_eq!(
                stdout.contains("upstream_gem_install_refreshed"),
                !dry,
                "{stdout}"
            );
            assert_eq!(read(manifest).contains(".socket/vendor/gem/"), dry);
            assert_eq!(read(inactive), before);
            assert_eq!(read(".socket/vendor/state.json"), ledger);
            assert_eq!(
                installed_lib(&gem_dir),
                if dry { PATCHED_LIB } else { UPSTREAM_LIB }
            );
            assert_eq!(std::fs::read(&cache).unwrap(), real_gem(PATCHED_LIB));
        }
    }
}

/// The human run says what it replaced, after its own line for the gem,
/// and rollback's "keeps its patched bytes" note no longer counts the gem.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_reports_the_refresh_in_a_human_run() {
    let own_lines = [
        format!("Reverted vendoring for {PURL}"),
        format!("Reverted vendoring for {PURL}"),
        "Reverted 1 vendored package".to_string(),
    ];
    for (unwind, own_line) in VENDORED_UNWINDS.into_iter().zip(own_lines) {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, _) = hosted_then_vendored(&server, &proj).await;

        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), unwind);
        assert_eq!(code, 0, "{unwind:?}: {stdout}\n{stderr}");
        assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "{unwind:?}");
        let replaced = format!(
            "Replaced the installed copy of 1 gem with the upstream build: {DEP} {DEP_VERSION}."
        );
        assert_eq!(stdout.matches(&replaced).count(), 1, "{unwind:?}: {stdout}");
        assert!(stdout.contains(&own_line), "{unwind:?}: {stdout}");
        if unwind[0] != "vendor" {
            assert!(
                stdout.find(&own_line) < stdout.find(&replaced),
                "{unwind:?}: {stdout}"
            );
        }
        assert!(
            !stdout.contains("patched bytes in installed trees")
                && !stderr.contains("upstream_gem")
                && !stderr.contains("Warning:"),
            "{unwind:?}: nothing is left to warn about:\n{stdout}\n{stderr}"
        );
    }
}

/// A copy the unwind may not or cannot refresh is left exactly as it was
/// and named with a remedy that works: `--no-gem-install-refresh`, and an
/// upstream gem that cannot be downloaded.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_names_an_install_it_leaves_on_the_patched_build() {
    for (unwind, opt_out) in VENDORED_UNWINDS
        .into_iter()
        .flat_map(|unwind| [(unwind, true), (unwind, false)])
    {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = hosted_then_vendored(&server, &proj).await;
        let home = project_home(&proj);
        let held_before = snapshot(&home);
        if !opt_out {
            // rubygems.org names the upstream sha256 but its download fails.
            Mock::given(method("GET"))
                .and(path(format!("/upstream/gems/{DEP}-{DEP_VERSION}.gem")))
                .respond_with(ResponseTemplate::new(503))
                .with_priority(1)
                .mount(&server)
                .await;
        }

        let mut args = unwind.to_vec();
        args.push("--json");
        if opt_out {
            args.push("--no-gem-install-refresh");
        }
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env = common::parse_json_envelope(&stdout);
        let case = format!("{unwind:?} opt_out={opt_out}");
        assert_eq!(code, 0, "{case}: {env}\nstderr:\n{stderr}");
        assert!(
            snapshot(&home) == held_before,
            "{case}: the gem home changed: {env}"
        );
        let text = env.to_string();
        let spec = home
            .join("specifications")
            .join(format!("{DEP}-{DEP_VERSION}.gemspec"));
        for needle in [
            "upstream_gem_stale_install",
            gem_dir.to_str().unwrap(),
            spec.to_str().unwrap(),
            archive.to_str().unwrap(),
            "bundle install",
        ] {
            // The envelope JSON-escapes a Windows path's backslashes.
            let needle = needle.replace('\\', "\\\\");
            assert!(text.contains(&needle), "{case}: no {needle:?} in {env}");
        }
        assert!(
            !text.contains("upstream_gem_install_refreshed"),
            "{case}: {env}"
        );
    }
}

/// The human run of the same: one warning with the remedy as a command,
/// and rollback's reinstall note still counts the gem.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_warns_once_in_a_human_run() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = hosted_then_vendored(&server, &proj).await;

        let mut args = unwind.to_vec();
        args.push("--no-gem-install-refresh");
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        assert_eq!(code, 0, "{unwind:?}: {stdout}\n{stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{unwind:?}");
        let warning = "Warning: 1 gem still holds the patched build on disk after the switch \
                       back to the upstream registry";
        assert_eq!(stderr.matches(warning).count(), 1, "{unwind:?}: {stderr}");
        assert!(
            stderr.contains(&format!(
                "rm -f {}",
                shell_word(
                    &project_home(&proj)
                        .join("specifications")
                        .join(format!("{DEP}-{DEP_VERSION}.gemspec"))
                )
            )) && stderr.contains(&format!("{} && bundle install", shell_word(&archive))),
            "{unwind:?}: {stderr}"
        );
        assert!(
            !stderr.contains("Re-run"),
            "{unwind:?}: a second unwind has nothing to unwind: {stderr}"
        );
        assert!(!stdout.contains("Replaced the installed copy"), "{stdout}");
        if unwind[0] == "rollback" {
            assert!(
                stdout.contains("1 unwired package keeps its patched bytes"),
                "{stdout}"
            );
        }
    }
}

/// A registry that is refused (plain http, and not this machine) is not
/// asked what the upstream gem is, in a vendored unwind as in a hosted one:
/// the installed copy is left exactly as it was and reported as one that
/// could not be checked, with the reason, not passed over while it still
/// holds the patched build.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_reports_the_copy_a_refused_registry_left_unchecked() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, _) = hosted_then_vendored(&server, &proj).await;
        let home = project_home(&proj);
        let held_before = snapshot(&home);
        let asked_before = server.received_requests().await.unwrap().len();

        let mut args = unwind.to_vec();
        args.push("--json");
        // Refused before any request: nothing is looked up or sent.
        let (code, stdout, stderr) = unwind_run_with_registry(
            &proj,
            &server.uri(),
            &args,
            "http://gemstash.example.test:9292",
        );
        let env = common::parse_json_envelope(&stdout);
        let case = format!("{unwind:?}");
        assert_eq!(code, 0, "{case}: {env}\nstderr:\n{stderr}");
        assert!(
            snapshot(&home) == held_before,
            "{case}: the gem home changed: {env}"
        );
        let text = env.to_string();
        for needle in [
            "upstream_gem_stale_install",
            "could not be checked against the upstream gem",
            "`http://gemstash.example.test:9292` is not an https URL",
            "set it to an https URL",
            gem_dir.to_str().unwrap(),
        ] {
            // The envelope JSON-escapes a Windows path's backslashes.
            let needle = needle.replace('\\', "\\\\");
            assert!(text.contains(&needle), "{case}: no {needle:?} in {env}");
        }
        assert!(
            !text.contains("upstream_gem_install_refreshed"),
            "{case}: {env}"
        );
        let upstream_asked = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .skip(asked_before)
            .any(|request| request.url.path().starts_with("/upstream/"));
        assert!(!upstream_asked, "{case}: the unwind asked a registry");
    }
}

/// A gem that was only ever vendored still has the upstream build
/// installed: its unwind changes nothing in the gem home, downloads no
/// gem and raises nothing about it.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_leaves_an_upstream_install_alone() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_upstream_gem(&server, &upstream).await;
        mount_vendored_grant(&server, &patched).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let home = project_home(&proj);
        install_real_gem(&home, UPSTREAM_LIB);
        let uri = server.uri();
        let (code, stdout, stderr) = unwind_run(
            &proj,
            &uri,
            &["scan", "--mode", "vendored", "--yes", "--json"],
        );
        assert_eq!(code, 0, "vendored scan:\n{stdout}\n{stderr}");
        let held_before = snapshot(&home);
        let requests_before = server.received_requests().await.unwrap_or_default().len();

        let mut args = unwind.to_vec();
        args.push("--json");
        let (code, stdout, stderr) = unwind_run(&proj, &uri, &args);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{unwind:?}: {env}\nstderr:\n{stderr}");
        assert!(
            snapshot(&home) == held_before,
            "{unwind:?}: the gem home changed: {env}"
        );
        let fetched: Vec<String> = server.received_requests().await.unwrap_or_default()
            [requests_before..]
            .iter()
            .map(|r| r.url.path().to_string())
            .filter(|path| path.contains("/gems/"))
            .collect();
        assert!(fetched.is_empty(), "{unwind:?}: downloaded {fetched:?}");
        let text = env.to_string();
        for code in [
            "upstream_gem_install_refreshed",
            "upstream_gem_stale_install",
        ] {
            assert!(!text.contains(code), "{unwind:?}: {code} in {env}");
        }
    }
}

/// #2214: rollback's "keeps its patched bytes" note, and the
/// `reinstall_required` warning `--json` carries for it, are about the
/// installed trees. Vendored mode never touches a gem home, so a gem that
/// was only ever vendored has nothing patched there once its pair is
/// restored: its installed copy is the upstream build, which its archive
/// in the gem home and the ledger record's pre-patch hashes prove.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_of_an_only_vendored_gem_names_no_reinstall() {
    for json in [true, false] {
        let case = format!("json={json}");
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_upstream_gem(&server, &upstream).await;
        mount_vendored_grant(&server, &patched).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let pair_before = (
            std::fs::read(proj.join("Gemfile")).unwrap(),
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
        );
        let home = project_home(&proj);
        install_real_gem(&home, UPSTREAM_LIB);
        let uri = server.uri();
        let (code, stdout, stderr) = unwind_run(
            &proj,
            &uri,
            &["scan", "--mode", "vendored", "--yes", "--json"],
        );
        assert_eq!(code, 0, "{case}: vendored scan:\n{stdout}\n{stderr}");
        assert!(
            std::fs::read_to_string(proj.join("Gemfile"))
                .unwrap()
                .contains(".socket/vendor/gem/"),
            "{case}: premise: the gem is vendored"
        );
        let held_before = snapshot(&home);

        let mut args = vec!["rollback", "--yes"];
        if json {
            args.push("--json");
        }
        let (code, stdout, stderr) = unwind_run(&proj, &uri, &args);
        assert_eq!(code, 0, "{case}:\n{stdout}\n{stderr}");
        let pair_after = (
            std::fs::read(proj.join("Gemfile")).unwrap(),
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
        );
        assert!(pair_after == pair_before, "{case}: the pair is restored");
        assert!(
            snapshot(&home) == held_before,
            "{case}: the gem home is untouched"
        );
        if json {
            let env = common::parse_json_envelope(&stdout);
            assert_eq!(env["status"], "success", "{case}: {env}");
            assert!(
                details_with_code(&env, "reinstall_required").is_empty(),
                "{case}: no installed tree holds patched bytes: {env}"
            );
        } else {
            assert!(
                stdout.contains(&format!("Reverted vendoring for {PURL}")),
                "{case}:\n{stdout}"
            );
            assert!(
                !stdout.contains("patched bytes in installed trees")
                    && !stderr.contains("Warning:"),
                "{case}: nothing is left to reinstall:\n{stdout}\n{stderr}"
            );
        }
    }
}

/// The other side of #2214: an installed copy the unwind could not prove
/// to be the upstream build is still counted. Here agent mode patched the
/// copy before the gem was vendored, and the gem comes from a remote the
/// unwind does not judge, so the patched files stay.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_still_names_a_reinstall_for_an_install_it_could_not_judge() {
    for json in [true, false] {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, _) =
            agent_then_vendored_from(&server, &proj, "https://gems.example.test").await;

        let mut args = vec!["rollback", "--yes"];
        if json {
            args.push("--json");
        }
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        assert_eq!(code, 0, "json={json}:\n{stdout}\n{stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "json={json}: premise");
        if json {
            let env = common::parse_json_envelope(&stdout);
            assert_eq!(
                details_with_code(&env, "reinstall_required").len(),
                1,
                "{env}"
            );
        } else {
            assert!(
                stdout.contains("1 unwired package keeps its patched bytes in installed trees"),
                "{stdout}\n{stderr}"
            );
        }
    }
}

/// #2214, a copy the gem home's archive alone would call upstream: agent
/// mode patched it in place, beside the upstream archive, and standalone
/// `vendor` then vendored the gem from the manifest. Rollback may only
/// drop its reinstall warning when the installed copy no longer holds the
/// patched file.
#[tokio::test(flavor = "multi_thread")]
async fn rollback_never_calls_an_agent_patched_install_upstream() {
    let server = MockServer::start().await;
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_upstream_gem(&server, &upstream).await;
    mount_vendored_grant(&server, &patched).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let gem_dir = agent_patched_install(&proj, &home);
    let uri = server.uri();
    let (code, stdout, stderr) = unwind_run(&proj, &uri, &["vendor", "--yes", "--json"]);
    assert_eq!(code, 0, "vendor:\n{stdout}\n{stderr}");
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "premise");
    assert_eq!(
        std::fs::read(home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"))).unwrap(),
        upstream,
        "premise: the archive beside it is the upstream one"
    );

    let (code, stdout, stderr) = unwind_run(&proj, &uri, &["rollback", "--yes", "--json"]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(
        installed_lib(&gem_dir),
        PATCHED_LIB,
        "premise: this rollback leaves the installed copy patched: {env}"
    );
    assert_eq!(
        details_with_code(&env, "reinstall_required").len(),
        1,
        "the copy is left patched, so the warning stays: {env}"
    );
}

/// A project whose gem agent mode patched in place and a vendored scan
/// then took over: the takeover moved the manifest record into the vendor
/// ledger and left the installed copy (patched files, upstream archive in
/// the gem home's `cache/`) alone. Returns the installed gem dir and that
/// archive.
async fn agent_then_vendored(server: &MockServer, proj: &Path) -> (PathBuf, PathBuf) {
    agent_then_vendored_from(server, proj, "https://rubygems.org").await
}

/// [`agent_then_vendored`], with `remote` as the pair's gem source.
async fn agent_then_vendored_from(
    server: &MockServer,
    proj: &Path,
    remote: &str,
) -> (PathBuf, PathBuf) {
    agent_patch_then_vendored(server, proj, remote, UUID, PATCHED_LIB).await
}

/// The uuid and the patched lib of an earlier patch of the fixture gem's
/// release: the one agent mode applied before the patch service replaced
/// it with the patch the vendored scan takes ([`UUID`], [`PATCHED_LIB`]).
const EARLIER_UUID: &str = "0e1d2c3b-4a59-4687-9a6b-5c4d3e2f1a0b";
const EARLIER_LIB: &str =
    "module StaleProbeGem\n  def self.status\n    \"PATCHED-EARLIER\"\n  end\nend\n";

/// [`agent_then_vendored`] over an earlier patch: agent mode applied
/// [`EARLIER_UUID`] in place, and the vendored scan vendors the patch that
/// replaced it. The takeover drops the earlier patch's manifest record,
/// and the installed copy keeps that patch's files.
async fn earlier_agent_patch_then_vendored(server: &MockServer, proj: &Path) -> (PathBuf, PathBuf) {
    agent_patch_then_vendored(
        server,
        proj,
        "https://rubygems.org",
        EARLIER_UUID,
        EARLIER_LIB,
    )
    .await
}

/// [`agent_then_vendored_from`], with `agent_uuid` and `agent_lib` as the
/// patch agent mode applied in place before the vendored scan.
async fn agent_patch_then_vendored(
    server: &MockServer,
    proj: &Path,
    remote: &str,
    agent_uuid: &str,
    agent_lib: &str,
) -> (PathBuf, PathBuf) {
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(server, None, &sha256_of(&patched)).await;
    serve_upstream_gem(server, &upstream).await;
    mount_vendored_grant(server, &patched).await;
    std::fs::create_dir_all(proj).unwrap();
    write_manifest_pair(proj);
    for file in ["Gemfile", "Gemfile.lock"] {
        let text = std::fs::read_to_string(proj.join(file)).unwrap();
        assert!(text.contains("https://rubygems.org"), "premise: {text}");
        std::fs::write(
            proj.join(file),
            text.replace("https://rubygems.org", remote),
        )
        .unwrap();
    }
    let home = project_home(proj);
    let gem_dir = agent_patched_install_of(proj, &home, agent_uuid, agent_lib);
    let archive = home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"));

    let uri = server.uri();
    let (code, stdout, stderr) = unwind_run(
        proj,
        &uri,
        &["scan", "--mode", "vendored", "--yes", "--json"],
    );
    assert_eq!(code, 0, "takeover:\n{stdout}\n{stderr}");
    let gemfile = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
    assert!(
        gemfile.contains(".socket/vendor/gem/"),
        "premise:\n{gemfile}"
    );
    let manifest = std::fs::read_to_string(proj.join(".socket").join("manifest.json")).unwrap();
    assert!(
        stdout.contains("vendor_manifest_record_migrated") && !manifest.contains(PURL),
        "premise: the takeover owns the record now:\n{stdout}\n{manifest}"
    );
    assert_eq!(installed_lib(&gem_dir), agent_lib, "premise");
    assert_eq!(std::fs::read(&archive).unwrap(), upstream, "premise");
    (gem_dir, archive)
}

/// The gem downloads (`/gems/<leaf>.gem`, from any registry) among the
/// requests `server` received after the first `skip`.
async fn gem_downloads_since(server: &MockServer, skip: usize) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .skip(skip)
        .map(|request| request.url.path().to_string())
        .filter(|path| path.contains("/gems/"))
        .collect()
}

/// #2093: a vendored takeover of a gem agent mode patched in place drops
/// the manifest record and keeps the patched files in the installed copy.
/// Once the vendored gem is unwound Bundler loads that copy again, and no
/// record is left that could undo the patch. The unwind therefore puts
/// the upstream gem back, from the upstream archive RubyGems kept in the
/// gem home (nothing is downloaded), and leaves nothing of agent mode's
/// in the gem dir.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_restores_an_install_agent_mode_patched() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = agent_then_vendored(&server, &proj).await;
        let asked_before = server.received_requests().await.unwrap().len();

        let mut args = unwind.to_vec();
        args.push("--json");
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{unwind:?}: {env}\nstderr:\n{stderr}");
        let pair = format!(
            "{}{}",
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap()
        );
        assert!(
            !pair.contains(".socket/vendor/"),
            "{unwind:?}: the gem is back on its upstream entry:\n{pair}"
        );
        assert_eq!(
            installed_lib(&gem_dir),
            UPSTREAM_LIB,
            "{unwind:?}: the installed copy is the upstream build again: {env}"
        );
        assert!(
            !gem_dir.join(".socket-patch-kept").exists(),
            "{unwind:?}: the copy is a fresh install of the upstream gem: {env}"
        );
        assert_eq!(
            std::fs::read(&archive).unwrap(),
            real_gem(UPSTREAM_LIB),
            "{unwind:?}: the upstream archive is untouched: {env}"
        );
        let fetched = gem_downloads_since(&server, asked_before).await;
        assert!(fetched.is_empty(), "{unwind:?}: downloaded {fetched:?}");
        let text = env.to_string();
        assert!(
            text.contains("upstream_gem_install_refreshed")
                && !text.contains("upstream_gem_stale_install"),
            "{unwind:?}: {env}"
        );
    }
}

/// #2587: the patch agent mode applied in place was replaced by a newer
/// patch of the release before the vendored scan, so the takeover vendored
/// the newer patch and dropped the record of the one in the installed
/// files. Once the vendored gem is unwound Bundler loads that copy again,
/// and it holds neither the upstream files nor the vendored patch's. The
/// unwind puts the upstream gem back all the same, from the upstream
/// archive RubyGems kept in the gem home.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_restores_an_install_holding_an_earlier_agent_patch() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = earlier_agent_patch_then_vendored(&server, &proj).await;
        let asked_before = server.received_requests().await.unwrap().len();

        let mut args = unwind.to_vec();
        args.push("--json");
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{unwind:?}: {env}\nstderr:\n{stderr}");
        let pair = format!(
            "{}{}",
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap()
        );
        assert!(
            !pair.contains(".socket/vendor/"),
            "{unwind:?}: the gem is back on its upstream entry:\n{pair}"
        );
        assert_eq!(
            installed_lib(&gem_dir),
            UPSTREAM_LIB,
            "{unwind:?}: the installed copy is the upstream build again: {env}"
        );
        assert_eq!(
            std::fs::read(&archive).unwrap(),
            real_gem(UPSTREAM_LIB),
            "{unwind:?}: the upstream archive is untouched: {env}"
        );
        let fetched = gem_downloads_since(&server, asked_before).await;
        assert!(fetched.is_empty(), "{unwind:?}: downloaded {fetched:?}");
        let text = env.to_string();
        assert!(
            text.contains("upstream_gem_install_refreshed")
                && !text.contains("upstream_gem_stale_install"),
            "{unwind:?}: {env}"
        );
    }
}

/// #2587: such a copy that the unwind may not replace
/// (`--no-gem-install-refresh`) or cannot (`--offline` with the archive
/// pruned) is left exactly as it was and named with the files to remove.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_names_an_install_holding_an_earlier_agent_patch() {
    for (unwind, opt_out) in VENDORED_UNWINDS
        .into_iter()
        .flat_map(|unwind| [(unwind, true), (unwind, false)])
    {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = earlier_agent_patch_then_vendored(&server, &proj).await;
        let home = project_home(&proj);
        if !opt_out {
            std::fs::remove_dir_all(archive.parent().unwrap()).unwrap();
        }
        let held_before = snapshot(&home);

        let mut args = unwind.to_vec();
        args.push("--json");
        args.push(if opt_out {
            "--no-gem-install-refresh"
        } else {
            "--offline"
        });
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env = common::parse_json_envelope(&stdout);
        let case = format!("{unwind:?} opt_out={opt_out}");
        assert_eq!(code, 0, "{case}: {env}\nstderr:\n{stderr}");
        assert!(
            snapshot(&home) == held_before,
            "{case}: the gem home changed: {env}"
        );
        let text = env.to_string();
        for needle in ["upstream_gem_stale_install", gem_dir.to_str().unwrap()] {
            // The envelope JSON-escapes a Windows path's backslashes.
            let needle = needle.replace('\\', "\\\\");
            assert!(text.contains(&needle), "{case}: no {needle:?} in {env}");
        }
        assert!(
            !text.contains("upstream_gem_install_refreshed"),
            "{case}: {env}"
        );
    }
}

/// The same with the gem home's `cache/` pruned (Bundler 4.1 `prune`, a
/// Docker image's `rm -rf ruby/*/cache`): the ledger's record still proves
/// the installed files are the patched ones, so the upstream gem is
/// downloaded and installed over them.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_restores_an_agent_patched_install_without_its_archive() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = agent_then_vendored(&server, &proj).await;
        std::fs::remove_dir_all(archive.parent().unwrap()).unwrap();
        let asked_before = server.received_requests().await.unwrap().len();

        let mut args = unwind.to_vec();
        args.push("--json");
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{unwind:?}: {env}\nstderr:\n{stderr}");
        assert_eq!(
            installed_lib(&gem_dir),
            UPSTREAM_LIB,
            "{unwind:?}: the installed copy is the upstream build again: {env}"
        );
        assert_eq!(
            gem_downloads_since(&server, asked_before).await,
            [format!("/upstream/gems/{DEP}-{DEP_VERSION}.gem")],
            "{unwind:?}: one download, of the upstream gem"
        );
        let text = env.to_string();
        assert!(
            text.contains("upstream_gem_install_refreshed")
                && !text.contains("upstream_gem_stale_install"),
            "{unwind:?}: {env}"
        );
    }
}

/// An agent-patched copy the unwind may not replace
/// (`--no-gem-install-refresh`) or cannot (`--offline` with the archive
/// pruned) is left exactly as it was and named with the files to remove,
/// not passed over as if it were the upstream build.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_names_an_agent_patched_install_it_leaves() {
    for (unwind, opt_out) in VENDORED_UNWINDS
        .into_iter()
        .flat_map(|unwind| [(unwind, true), (unwind, false)])
    {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, archive) = agent_then_vendored(&server, &proj).await;
        let home = project_home(&proj);
        if !opt_out {
            std::fs::remove_dir_all(archive.parent().unwrap()).unwrap();
        }
        let held_before = snapshot(&home);

        let mut args = unwind.to_vec();
        args.push("--json");
        args.push(if opt_out {
            "--no-gem-install-refresh"
        } else {
            "--offline"
        });
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env = common::parse_json_envelope(&stdout);
        let case = format!("{unwind:?} opt_out={opt_out}");
        assert_eq!(code, 0, "{case}: {env}\nstderr:\n{stderr}");
        assert!(
            snapshot(&home) == held_before,
            "{case}: the gem home changed: {env}"
        );
        let text = env.to_string();
        let spec = home
            .join("specifications")
            .join(format!("{DEP}-{DEP_VERSION}.gemspec"));
        for needle in [
            "upstream_gem_stale_install",
            gem_dir.to_str().unwrap(),
            spec.to_str().unwrap(),
            "bundle install",
        ] {
            // The envelope JSON-escapes a Windows path's backslashes.
            let needle = needle.replace('\\', "\\\\");
            assert!(text.contains(&needle), "{case}: no {needle:?} in {env}");
        }
        assert!(
            !text.contains("upstream_gem_install_refreshed"),
            "{case}: {env}"
        );
    }
}

/// A manifest record for the gem means its in-place patch is agent mode's
/// and still on record, so a vendored unwind does not end it:
/// `vendor --revert` undoes the vendoring only and leaves the installed
/// copy as it is. Two ways there: standalone `vendor`, which works from
/// the manifest and keeps the record in it, and an agent-mode record
/// written again after a vendored takeover.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_leaves_an_install_the_manifest_still_records() {
    for standalone in [true, false] {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let home = project_home(&proj);
        let uri = server.uri();
        let gem_dir = if standalone {
            let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
            mount_api_for(&server, None, &sha256_of(&patched)).await;
            serve_upstream_gem(&server, &upstream).await;
            mount_vendored_grant(&server, &patched).await;
            std::fs::create_dir_all(&proj).unwrap();
            write_manifest_pair(&proj);
            let gem_dir = agent_patched_install(&proj, &home);
            let (code, stdout, stderr) = unwind_run(&proj, &uri, &["vendor", "--yes", "--json"]);
            assert_eq!(code, 0, "vendor:\n{stdout}\n{stderr}");
            gem_dir
        } else {
            let (gem_dir, _) = agent_then_vendored(&server, &proj).await;
            common::write_in_place_patch_record(
                &proj.join(".socket"),
                PURL,
                UUID,
                "lib/stale_probe_gem.rb",
                UPSTREAM_LIB.as_bytes(),
                PATCHED_LIB.as_bytes(),
            );
            gem_dir
        };
        let case = format!("standalone={standalone}");
        let manifest_path = proj.join(".socket").join("manifest.json");
        assert!(
            std::fs::read_to_string(proj.join("Gemfile"))
                .unwrap()
                .contains(".socket/vendor/gem/")
                && std::fs::read_to_string(&manifest_path)
                    .unwrap()
                    .contains(PURL),
            "{case}: premise: vendored, with the record in the manifest"
        );
        let held_before = snapshot(&home);

        let (code, stdout, stderr) =
            unwind_run(&proj, &uri, &["vendor", "--revert", "--yes", "--json"]);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{case}: {env}\nstderr:\n{stderr}");
        assert!(
            !std::fs::read_to_string(proj.join("Gemfile"))
                .unwrap()
                .contains(".socket/vendor/"),
            "{case}: the vendoring is undone: {env}"
        );
        assert!(
            snapshot(&home) == held_before,
            "{case}: the gem home changed: {env}"
        );
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{case}");
        assert!(
            std::fs::read_to_string(&manifest_path)
                .unwrap()
                .contains(PURL),
            "{case}: the manifest keeps the record: {env}"
        );
        let text = env.to_string();
        for code in [
            "upstream_gem_install_refreshed",
            "upstream_gem_stale_install",
        ] {
            assert!(!text.contains(code), "{case}: {code} in {env}");
        }
    }
}

/// A gem the lock resolves from another remote is not judged, as in every
/// unwind refresh: nothing proves its restored entry is the upstream one,
/// and rubygems.org is not asked about a gem that is not its own.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_does_not_judge_an_agent_patched_gem_from_another_remote() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, _) =
            agent_then_vendored_from(&server, &proj, "https://gems.example.test").await;
        let home = project_home(&proj);
        let held_before = snapshot(&home);
        let asked_before = server.received_requests().await.unwrap().len();

        let mut args = unwind.to_vec();
        args.push("--json");
        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), &args);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{unwind:?}: {env}\nstderr:\n{stderr}");
        assert!(
            std::fs::read_to_string(proj.join("Gemfile.lock"))
                .unwrap()
                .contains("remote: https://gems.example.test/"),
            "{unwind:?}: premise: back on the other remote"
        );
        assert!(
            snapshot(&home) == held_before,
            "{unwind:?}: the gem home changed: {env}"
        );
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{unwind:?}");
        let upstream_asked = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .skip(asked_before)
            .any(|request| request.url.path().starts_with("/upstream/"));
        assert!(!upstream_asked, "{unwind:?}: the unwind asked rubygems.org");
        let text = env.to_string();
        for code in [
            "upstream_gem_install_refreshed",
            "upstream_gem_stale_install",
        ] {
            assert!(!text.contains(code), "{unwind:?}: {code} in {env}");
        }
    }
}

/// The human run says what it replaced, and rollback's "keeps its patched
/// bytes" note no longer counts the gem.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_unwind_reports_the_agent_patched_refresh_in_a_human_run() {
    for unwind in VENDORED_UNWINDS {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, _) = agent_then_vendored(&server, &proj).await;

        let (code, stdout, stderr) = unwind_run(&proj, &server.uri(), unwind);
        assert_eq!(code, 0, "{unwind:?}: {stdout}\n{stderr}");
        assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "{unwind:?}");
        assert!(
            stdout.contains(&format!(
                "Replaced the installed copy of 1 gem with the upstream build: {DEP} \
                 {DEP_VERSION}."
            )),
            "{unwind:?}: {stdout}\n{stderr}"
        );
        assert!(
            !stdout.contains("keeps its patched bytes") && !stderr.contains("still holds"),
            "{unwind:?}: {stdout}\n{stderr}"
        );
    }
}

/// What `scan --mode agent` leaves of the fixture gem under `home`: the
/// upstream install with its lib patched in place, the upstream archive
/// still in the home's `cache/`, and the manifest record (with both blobs)
/// that proves the patch. Returns the gem dir.
fn agent_patched_install(proj: &Path, home: &Path) -> PathBuf {
    agent_patched_install_of(proj, home, UUID, PATCHED_LIB)
}

/// [`agent_patched_install`], with the patch `uuid` whose patched lib is
/// `lib` as the one agent mode applied.
fn agent_patched_install_of(proj: &Path, home: &Path, uuid: &str, lib: &str) -> PathBuf {
    let gem_dir = install_real_gem(home, UPSTREAM_LIB);
    std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), lib).unwrap();
    common::write_in_place_patch_record(
        &proj.join(".socket"),
        PURL,
        uuid,
        "lib/stale_probe_gem.rb",
        UPSTREAM_LIB.as_bytes(),
        lib.as_bytes(),
    );
    // A file of agent mode's own inside the gem dir (a native gem keeps its
    // original build there).
    std::fs::write(gem_dir.join(".socket-patch-kept"), "kept").unwrap();
    gem_dir
}

/// #2089: a gem agent mode patched in place keeps the upstream archive in
/// the gem home's `cache/`. Once the hosted scan pins the patched gem's
/// checksum in the lock, `bundle pristine` and `bundle install
/// --redownload` reinstall from that archive: Bundler 2.6 and later remove
/// the gem and fail on the checksum, older ones bring the unpatched gem
/// back. So the scan replaces that archive with the patched gem and leaves
/// the gem dir, whose files are patched already, exactly as it is;
/// `rollback` still gives the upstream gem back.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_replaces_the_upstream_archive_beside_an_agent_patched_install() {
    let server = MockServer::start().await;
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    serve_upstream_gem(&server, &upstream).await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let gem_dir = agent_patched_install(&proj, &home);
    let cache = home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"));
    assert_eq!(std::fs::read(&cache).unwrap(), upstream, "fixture");

    // A dry run says the copy would be replaced and changes nothing.
    let uri = server.uri();
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--dry-run"]),
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(
        warnings_with_code(&env, "redirect_gem_install_would_refresh").len(),
        1,
        "{env}"
    );
    assert_eq!(std::fs::read(&cache).unwrap(), upstream);

    let (code, stdout, stderr) =
        common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(hosted_pinned(&env), 1, "{env}");
    assert!(
        stale_warnings(&env).is_empty(),
        "nothing is left stale: {env}"
    );
    let notes = warnings_with_code(&env, "redirect_gem_install_refreshed");
    assert!(
        notes.len() == 1
            && notes[0].contains(&cache.display().to_string())
            && notes[0].contains("patched in place"),
        "the archive, and only it: {env}"
    );
    assert!(
        gem_dir.join(".socket-patch-kept").is_file(),
        "the gem dir is not replaced"
    );
    assert_eq!(
        std::fs::read(&cache).unwrap(),
        patched,
        "the archive RubyGems reinstalls from is the one the lock pins"
    );
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    assert!(
        !home.join(".socket-patch-refresh").exists(),
        "no stage left"
    );

    // A re-scan has nothing to refresh and nothing to warn about.
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !stderr.contains("Replaced")
            && !stderr.contains("upstream archive")
            && !stderr.contains("still unpatched"),
        "{stderr}"
    );

    // `rollback` undoes both the hosted pin and the agent record: the
    // upstream files and the upstream archive are back.
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
    let rubygems = format!("{uri}/upstream");
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &[
            "rollback",
            "--yes",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ],
        &[("SOCKET_RUBYGEMS_URL", rubygems.as_str())],
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
    assert_eq!(std::fs::read(&cache).unwrap(), upstream);
}

/// The same copy where the run may not replace it: it is left byte for
/// byte as it was, and the warning says what is wrong with it (the archive,
/// not the files, which are patched) and how to fix it. A shared gem home
/// gets the project-local path or `--gem-refresh-shared`;
/// `--no-gem-install-refresh` gets the files to remove.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_patched_install_the_run_may_not_replace_is_warned_about() {
    let server = MockServer::start().await;
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let uri = server.uri();
    let leaf = format!("{DEP}-{DEP_VERSION}");

    // Project-local, refresh turned off.
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = project_home(&proj);
    let gem_dir = agent_patched_install(&proj, &home);
    let cache = home.join("cache").join(format!("{leaf}.gem"));
    let spec = home.join("specifications").join(format!("{leaf}.gemspec"));
    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--no-gem-install-refresh"]),
        &[],
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\n{stderr}");
    let details = stale_warnings(&env);
    assert_eq!(details.len(), 1, "{env}");
    for needle in [
        "patched in place",
        "`--no-gem-install-refresh` is set",
        &format!("emove {} and run `bundle install`", cache.display()),
    ] {
        assert!(
            details[0].contains(needle),
            "missing {needle:?}: {details:?}"
        );
    }
    assert!(
        !details[0].contains("unpatched install")
            && !details[0].contains(&spec.display().to_string()),
        "the installed files are patched, and stay installed: {details:?}"
    );
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    assert_eq!(std::fs::read(&cache).unwrap(), upstream);

    // A shared gem home.
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write_manifest_pair(&proj);
    let home = tmp.path().join("system-home");
    let bin_dir = tmp.path().join("fake-bin");
    stage_system_home_copy(&home, &bin_dir);
    let gem_dir = agent_patched_install(&proj, &home);
    let cache = home.join("cache").join(format!("{leaf}.gem"));
    let path_env = [("PATH", bin_dir.to_str().unwrap())];
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &path_env);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    assert_eq!(
        std::fs::read(&cache).unwrap(),
        upstream,
        "the shared home is not touched"
    );
    for needle in [
        "Warning: 1 gem patched in place still has its upstream archive on disk after the \
         switch to hosted patches.",
        &format!(
            "  - Shared gem home {} (left alone, other projects may load it): {DEP} {DEP_VERSION}.",
            home.display()
        ),
        "run `bundle config set --local path vendor/bundle && bundle install`",
        "`--gem-refresh-shared`",
    ] {
        assert!(stderr.contains(needle), "missing {needle:?}:\n{stderr}");
    }
    assert!(!stderr.contains("still unpatched on disk"), "{stderr}");

    let (code, stdout, stderr) = common::run_with_env(
        &proj,
        &scan_args(&proj, &uri, &["--json", "--gem-refresh-shared"]),
        &path_env,
    );
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    assert_eq!(std::fs::read(&cache).unwrap(), patched);
    assert!(gem_dir.join(".socket-patch-kept").is_file());
}

// ── a hosted gem whose patch was superseded, taken over by vendored ───

/// The newer patch the service publishes for the fixture gem once the
/// project is hosted on [`UUID`].
const NEWER_UUID: &str = "9b0c1d2e-3f4a-4b5c-8d7e-8f9a0b1c2d3e";
const NEWER_PATCHED_LIB: &str =
    "module StaleProbeGem\n  def self.status\n    \"PATCHED AGAIN\"\n  end\nend\n";

/// The patch API once [`NEWER_UUID`] supersedes [`UUID`] (mount it on a
/// reset server): discovery, selection and the view name only the newer
/// patch, and its grant carries the vendored artifacts beside the hosted
/// override.
async fn mount_newer_patch(server: &MockServer) {
    let patched = real_gem(NEWER_PATCHED_LIB);
    mount_patch_api(
        server,
        NEWER_UUID,
        NEWER_PATCHED_LIB,
        None,
        &sha256_of(&patched),
    )
    .await;
    mount_vendored_grant_of(server, NEWER_UUID, &patched).await;
    serve_upstream_gem(server, &real_gem(UPSTREAM_LIB)).await;
}

/// A project hosted on [`UUID`], with the lock as `bundle install` leaves
/// it and the installed copy holding that patch's bytes, after the service
/// replaced the patch with [`NEWER_UUID`]. Returns the gem home.
async fn hosted_on_a_superseded_patch(server: &MockServer, proj: &Path) -> PathBuf {
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(server, None, &sha256_of(&patched)).await;
    serve_patched_gem(server, patched).await;
    std::fs::create_dir_all(proj).unwrap();
    write_manifest_pair(proj);
    let home = project_home(proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let uri = server.uri();
    let (code, _, stderr) = common::run_with_env(proj, &scan_args(proj, &uri, &["--json"]), &[]);
    assert_eq!(code, 0, "hosted scan:\n{stderr}");
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "premise");
    server.reset().await;
    mount_newer_patch(server).await;
    home
}

/// The events of `env` that name the fixture gem, as `action/errorCode`.
fn gem_events(env: &serde_json::Value) -> Vec<String> {
    env["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["purl"].as_str().is_some_and(|p| p.starts_with(PURL)))
        .map(|e| {
            format!(
                "{}/{}",
                e["action"].as_str().unwrap_or_default(),
                e["errorCode"].as_str().unwrap_or_default()
            )
        })
        .collect()
}

/// #2129: a gem on a hosted patch whose installed copy holds that patch's
/// bytes, after a newer patch was published for the same version. The
/// installed copy matches neither side of the newer patch, but the gem is
/// installed and its lock entry is ours: `scan --mode vendored` vendors
/// the newer patch, as it does on a checkout with no gems installed, and
/// leaves the installed copy alone. The dry run previews the same, and a
/// second run finds nothing left to do. `get --mode vendored` takes the
/// same path.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_takeover_of_a_hosted_gem_whose_patch_was_superseded() {
    let takeovers: [&[&str]; 2] = [
        &["scan", "--mode", "vendored"],
        &["get", NEWER_UUID, "--mode", "vendored"],
    ];
    for takeover in takeovers {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let home = hosted_on_a_superseded_patch(&server, &proj).await;
        let uri = server.uri();
        let held_before = snapshot(&home);
        let read_pair = || {
            format!(
                "{}{}",
                std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
                std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap()
            )
        };
        let pair_before = read_pair();
        let run = |extra: &[&str]| {
            let mut args = takeover.to_vec();
            args.extend(["--yes", "--json"]);
            args.extend(extra);
            let (code, stdout, stderr) = unwind_run(&proj, &uri, &args);
            let env = common::parse_json_envelope(&stdout);
            assert_eq!(code, 0, "{takeover:?} {extra:?}: {env}\nstderr:\n{stderr}");
            assert!(
                !env.to_string().contains("package_not_installed"),
                "{takeover:?} {extra:?}: the gem is installed: {env}"
            );
            env
        };

        run(&["--dry-run"]);
        assert_eq!(
            read_pair(),
            pair_before,
            "{takeover:?}: the dry run wrote nothing"
        );
        assert!(
            !proj.join(".socket").join("vendor").exists(),
            "{takeover:?}"
        );

        let env = run(&[]);
        let copy_rel = format!(".socket/vendor/gem/{NEWER_UUID}/{DEP}-{DEP_VERSION}");
        let pair = read_pair();
        assert!(
            pair.matches(&copy_rel).count() >= 2 && !pair.contains("/patch-registry/"),
            "{takeover:?}: the pair names the newer patch's copy and no hosted pin:\n{pair}\n{env}"
        );
        assert_eq!(
            installed_lib(&proj.join(&copy_rel)),
            NEWER_PATCHED_LIB,
            "{takeover:?}: the vendored copy is the newer patch"
        );
        assert!(
            snapshot(&home) == held_before,
            "{takeover:?}: the takeover left the installed copy alone: {env}"
        );

        let env = run(&[]);
        assert_eq!(
            read_pair(),
            pair,
            "{takeover:?}: the re-run changed the pair: {env}"
        );
        assert!(
            snapshot(&home) == held_before,
            "{takeover:?}: the re-run changed the installed copy: {env}"
        );
    }
}

/// #2129, the native-extension half: a hosted gem that builds an
/// extension cannot be vendored, superseded patch or not. The refusal
/// names that (`native_extensions_unsupported`), not a gem that is "not
/// installed", and the hosted pin stays. (A dry run of the scan previews
/// no native-extension refusal for any hosted gem, so only the real run is
/// held to this.)
#[tokio::test(flavor = "multi_thread")]
async fn vendored_takeover_of_a_superseded_native_gem_names_the_extension() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let home = hosted_on_a_superseded_patch(&server, &proj).await;
    let spec = home
        .join("specifications")
        .join(format!("{DEP}-{DEP_VERSION}.gemspec"));
    let text = std::fs::read_to_string(&spec).unwrap();
    std::fs::write(
        &spec,
        text.replace(
            "  s.require_paths",
            "  s.extensions = [\"ext/probe/extconf.rb\".freeze]\n  s.require_paths",
        ),
    )
    .unwrap();
    let pair_before = (
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
    );

    let (code, stdout, stderr) = unwind_run(
        &proj,
        &server.uri(),
        &["scan", "--mode", "vendored", "--yes", "--json"],
    );
    let env = common::parse_json_envelope(&stdout);
    let events = gem_events(&env);
    assert!(
        events
            .iter()
            .any(|e| e.ends_with("/native_extensions_unsupported")),
        "{events:?}\n{env}\nstderr:\n{stderr}"
    );
    assert!(!env.to_string().contains("package_not_installed"), "{env}");
    assert_ne!(code, 0, "{env}");
    assert_eq!(
        (
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        ),
        pair_before,
        "the hosted pin stays"
    );
    assert!(!proj.join(".socket").join("vendor").exists());
}

// ── an installed gem at other bytes, with one patch to vendor ─────────

/// #2289: the installed copy of a gem holds bytes that are neither side
/// of the one patch the run has for it. Agent mode patched it in place and
/// a newer patch was published since, or somebody edited the file.
/// Vendoring commits the service's copy and takes no file of the installed
/// one, so `scan --mode vendored` and `get --mode vendored` vendor the
/// patch as they do on a checkout with no gems installed, and leave the
/// installed copy alone. Before the fix both reported the gem as "no
/// installed package found on disk" and exited 1, after a dry run that
/// previewed the vendoring.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_takes_a_gem_whose_installed_copy_holds_other_bytes() {
    let takeovers: [&[&str]; 2] = [
        &["scan", "--mode", "vendored"],
        &["get", NEWER_UUID, "--mode", "vendored"],
    ];
    for installed in ["an earlier agent patch", "an edited file"] {
        for takeover in takeovers {
            let lane = format!("{installed}, {takeover:?}");
            let server = MockServer::start().await;
            let tmp = tempfile::tempdir().unwrap();
            let proj = tmp.path().join("proj");
            let home = vendorable_project(&server, &proj).await;
            let gem_dir = match installed {
                "an earlier agent patch" => agent_patched_install(&proj, &home),
                _ => {
                    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
                    let lib = gem_dir.join("lib").join("stale_probe_gem.rb");
                    std::fs::write(lib, "# edited by hand\n").unwrap();
                    gem_dir
                }
            };
            let held = installed_lib(&gem_dir);
            server.reset().await;
            mount_newer_patch(&server).await;
            let uri = server.uri();
            let home_before = snapshot(&home);
            let pair_before = read_pair(&proj);
            let run = |extra: &[&str]| {
                let mut args = takeover.to_vec();
                args.extend(["--yes", "--json"]);
                args.extend(extra);
                let (code, stdout, stderr) = unwind_run(&proj, &uri, &args);
                let env = common::parse_json_envelope(&stdout);
                assert!(
                    !env.to_string().contains("package_not_installed"),
                    "{lane} {extra:?}: the gem is installed: {env}"
                );
                assert_eq!(code, 0, "{lane} {extra:?}: {env}\nstderr:\n{stderr}");
                env
            };

            run(&["--dry-run"]);
            assert_eq!(read_pair(&proj), pair_before, "{lane}: the dry run");
            assert!(!proj.join(".socket").join("vendor").exists(), "{lane}");

            let env = run(&[]);
            let copy_rel = format!(".socket/vendor/gem/{NEWER_UUID}/{DEP}-{DEP_VERSION}");
            let (gemfile, lock) = read_pair(&proj);
            assert!(
                gemfile.contains(&copy_rel) && lock.contains(&copy_rel),
                "{lane}: the pair names the newer patch's copy:\n{gemfile}\n{lock}\n{env}"
            );
            assert_eq!(
                installed_lib(&proj.join(&copy_rel)),
                NEWER_PATCHED_LIB,
                "{lane}: the vendored copy is the newer patch"
            );
            assert_eq!(installed_lib(&gem_dir), held, "{lane}");
            assert!(
                snapshot(&home) == home_before,
                "{lane}: the installed copy is left alone: {env}"
            );

            let pair = read_pair(&proj);
            let env = run(&[]);
            assert_eq!(read_pair(&proj), pair, "{lane}: the re-run: {env}");
            assert!(snapshot(&home) == home_before, "{lane}: the re-run: {env}");
        }
    }
}

// ── a gem vendored mode refuses, patched in the mode its refusal names ──

/// The skip of a gem vendored mode cannot vendor that already holds the
/// selected patch in hosted or agent mode.
const PATCHED_IN_OTHER_MODE: &str = "vendor_gem_patched_in_other_mode";

/// Make the installed fixture gem one that builds a native extension, as
/// its gemspec in `home` declares it.
fn declare_native_extension(home: &Path) {
    let spec = home
        .join("specifications")
        .join(format!("{DEP}-{DEP_VERSION}.gemspec"));
    let text = std::fs::read_to_string(&spec).unwrap();
    assert!(text.contains("  s.require_paths"), "premise: {text}");
    std::fs::write(
        &spec,
        text.replace(
            "  s.require_paths",
            "  s.extensions = [\"ext/probe/extconf.rb\".freeze]\n  s.require_paths",
        ),
    )
    .unwrap();
}

/// The Gemfile and the lock of `proj`.
fn read_pair(proj: &Path) -> (String, String) {
    (
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
    )
}

/// The patch API of [`UUID`] with its vendored artifacts and the upstream
/// gem, and a project whose pair locks the fixture gem. Returns the gem
/// home.
async fn vendorable_project(server: &MockServer, proj: &Path) -> PathBuf {
    let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
    mount_api_for(server, None, &sha256_of(&patched)).await;
    serve_patched_gem(server, patched.clone()).await;
    serve_upstream_gem(server, &upstream).await;
    mount_vendored_grant(server, &patched).await;
    std::fs::create_dir_all(proj).unwrap();
    write_manifest_pair(proj);
    project_home(proj)
}

/// #2269: vendored mode refuses a gem that builds a native extension and
/// names hosted mode as the way to patch it. Once the gem holds the same
/// patch in hosted mode, a later `scan --mode vendored` has nothing left
/// to do for it: the gem is a skip that says where its patch is, the run
/// exits 0, the closing totals count the gem as patched, and the hosted
/// pin stays as it was.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_scan_skips_a_native_gem_that_holds_the_patch_in_hosted_mode() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let home = vendorable_project(&server, &proj).await;
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let uri = server.uri();
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    assert_eq!(code, 0, "hosted scan:\n{stderr}");
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "premise");
    declare_native_extension(&home);
    let pair_before = read_pair(&proj);
    let home_before = snapshot(&home);

    for _ in 0..2 {
        let (code, stdout, stderr) = unwind_run(
            &proj,
            &uri,
            &["scan", "--mode", "vendored", "--yes", "--json"],
        );
        let env = common::parse_json_envelope(&stdout);
        let events = gem_events(&env);
        assert!(
            events.contains(&format!("skipped/{PATCHED_IN_OTHER_MODE}"))
                && !events.iter().any(|e| e.starts_with("failed/")),
            "{events:?}\n{env}\nstderr:\n{stderr}"
        );
        assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
        assert_eq!(env["status"], "success", "{env}");
        let skip = env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| e["errorCode"] == PATCHED_IN_OTHER_MODE)
            .expect("the skip");
        let why = skip["reason"].as_str().unwrap_or_default();
        assert!(
            why.contains("hosted mode") && why.contains("native extension"),
            "{skip}"
        );
        assert_eq!(read_pair(&proj), pair_before, "the hosted pin stays");
        assert!(!proj.join(".socket").join("vendor").exists());
        assert!(snapshot(&home) == home_before, "the install is untouched");
    }

    // A human run: no error, and nothing of the gem is left to patch.
    let (code, stdout, stderr) = unwind_run(&proj, &uri, &["scan", "--mode", "vendored", "--yes"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let shown = format!("{stdout}\n{stderr}");
    assert!(!shown.contains("Error"), "{shown}");
    assert!(shown.contains("Nothing left to patch"), "{shown}");
    assert!(!shown.contains("failed"), "{shown}");
    assert!(shown.contains("patched in hosted mode"), "{shown}");
    assert_eq!(read_pair(&proj), pair_before, "the hosted pin stays");

    // `get --mode vendored` reads the same answer.
    let (code, stdout, stderr) = unwind_run(
        &proj,
        &uri,
        &["get", UUID, "--mode", "vendored", "--yes", "--json"],
    );
    let env = common::parse_json_envelope(&stdout);
    assert!(
        gem_events(&env).contains(&format!("skipped/{PATCHED_IN_OTHER_MODE}")),
        "{env}\nstderr:\n{stderr}"
    );
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(read_pair(&proj), pair_before, "the hosted pin stays");
}

/// #2269, the agent half: the same gem patched in place by agent mode
/// (the manifest records the patch and the installed copy holds it) is a
/// skip of the vendored scan, and its manifest record stays. (The scan's
/// dry run previews no native-extension refusal, so it is not held to
/// this.)
#[tokio::test(flavor = "multi_thread")]
async fn vendored_scan_skips_a_native_gem_that_holds_the_patch_in_agent_mode() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let home = vendorable_project(&server, &proj).await;
    let gem_dir = agent_patched_install(&proj, &home);
    declare_native_extension(&home);
    let uri = server.uri();
    let pair_before = read_pair(&proj);
    let manifest_path = proj.join(".socket").join("manifest.json");
    let manifest_before = std::fs::read_to_string(&manifest_path).unwrap();

    for extra in ["first run", "second run"] {
        let args = ["scan", "--mode", "vendored", "--yes", "--json"];
        let (code, stdout, stderr) = unwind_run(&proj, &uri, &args);
        let env = common::parse_json_envelope(&stdout);
        let events = gem_events(&env);
        assert!(
            events.contains(&format!("skipped/{PATCHED_IN_OTHER_MODE}"))
                && !events.iter().any(|e| e.starts_with("failed/")),
            "{extra:?}: {events:?}\n{env}\nstderr:\n{stderr}"
        );
        assert_eq!(code, 0, "{extra:?}: {env}\nstderr:\n{stderr}");
        assert!(
            env.to_string().contains("patched in agent mode"),
            "{extra:?}: {env}"
        );
        assert_eq!(read_pair(&proj), pair_before, "{extra:?}");
        assert!(!proj.join(".socket").join("vendor").exists(), "{extra:?}");
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            manifest_before,
            "{extra:?}: the agent record stays"
        );
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{extra:?}");
    }

    let (code, stdout, stderr) = unwind_run(&proj, &uri, &["scan", "--mode", "vendored", "--yes"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let shown = format!("{stdout}\n{stderr}");
    assert!(!shown.contains("Error"), "{shown}");
    assert!(shown.contains("Nothing left to patch"), "{shown}");
    assert!(shown.contains("patched in agent mode"), "{shown}");
}

/// The other side of #2269: a native gem that does not hold the patch
/// everywhere is still refused, and the run still fails. None of these
/// counts as patched: an upstream install with no record; a manifest
/// record whose patch is not in the installed copy; a patched copy beside
/// an unpatched one in the tree of another Ruby (`vex` and `apply
/// --check` judge every copy); a hosted pin whose installed copy is still
/// the upstream gem.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_scan_still_refuses_a_native_gem_that_is_not_patched() {
    for case in [
        "no record",
        "record not applied",
        "one of two copies unpatched",
        "hosted pin over an upstream install",
    ] {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let home = vendorable_project(&server, &proj).await;
        let uri = server.uri();
        let (gem_dir, left) = match case {
            "no record" => (install_real_gem(&home, UPSTREAM_LIB), UPSTREAM_LIB),
            "record not applied" => {
                let gem_dir = agent_patched_install(&proj, &home);
                std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), UPSTREAM_LIB)
                    .unwrap();
                (gem_dir, UPSTREAM_LIB)
            }
            "one of two copies unpatched" => {
                let other = home.with_file_name("3.2.0");
                install_real_gem(&other, UPSTREAM_LIB);
                declare_native_extension(&other);
                (agent_patched_install(&proj, &home), PATCHED_LIB)
            }
            _ => {
                let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
                let (code, _, stderr) =
                    common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
                assert_eq!(code, 0, "{case}: hosted scan:\n{stderr}");
                std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
                // The gem as it is before the pinned build is installed.
                std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), UPSTREAM_LIB)
                    .unwrap();
                (gem_dir, UPSTREAM_LIB)
            }
        };
        declare_native_extension(&home);
        let pair_before = read_pair(&proj);

        let (code, stdout, stderr) = unwind_run(
            &proj,
            &uri,
            &["scan", "--mode", "vendored", "--yes", "--json"],
        );
        let env = common::parse_json_envelope(&stdout);
        let events = gem_events(&env);
        assert!(
            events
                .iter()
                .any(|e| e == "failed/native_extensions_unsupported"),
            "{case}: {events:?}\n{env}\nstderr:\n{stderr}"
        );
        assert!(
            !env.to_string().contains(PATCHED_IN_OTHER_MODE),
            "{case}: {env}"
        );
        assert_ne!(code, 0, "{case}: {env}");
        assert_eq!(read_pair(&proj), pair_before, "{case}");
        assert_eq!(installed_lib(&gem_dir), left, "{case}");
    }
}

/// Declare the fixture gem inside a `group` block, where vendored mode
/// cannot edit its declaration and hosted mode can.
fn declare_in_group(proj: &Path) {
    std::fs::write(
        proj.join("Gemfile"),
        format!(
            "source \"https://rubygems.org\"\n\ngroup :development do\n  \
             gem \"{DEP}\", \"{DEP_VERSION}\"\nend\n"
        ),
    )
    .unwrap();
}

/// The refusal of a gem declared inside a block.
const DECLARATION_NOT_EDITABLE: &str = "gemfile_declaration_not_editable";

/// #2395: vendored mode refuses a gem whose `gem` line sits in a `group`
/// block and names hosted mode as the way to patch it. Once the gem holds
/// the same patch in hosted mode, a later `scan --mode vendored` (or `get
/// --mode vendored`) skips it and says where its patch is: exit 0, the
/// gem counted as patched, the pair and the install untouched.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_scan_skips_a_grouped_gem_that_holds_the_patch_in_hosted_mode() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let home = vendorable_project(&server, &proj).await;
    declare_in_group(&proj);
    let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
    let uri = server.uri();

    // The refusal that names hosted mode.
    let (code, stdout, stderr) = unwind_run(
        &proj,
        &uri,
        &["scan", "--mode", "vendored", "--yes", "--json"],
    );
    let env = common::parse_json_envelope(&stdout);
    assert!(
        gem_events(&env).contains(&format!("failed/{DECLARATION_NOT_EDITABLE}")),
        "premise: {env}\nstderr:\n{stderr}"
    );
    assert_ne!(code, 0, "premise: {env}");
    assert!(env.to_string().contains("--mode hosted"), "premise: {env}");

    // The remedy: the gem is patched in hosted mode and installed.
    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
    assert_eq!(code, 0, "hosted scan:\n{stderr}");
    std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "premise");
    let pair_before = read_pair(&proj);
    assert!(pair_before.0.contains("group :development do"), "premise");
    let home_before = snapshot(&home);

    for _ in 0..2 {
        let (code, stdout, stderr) = unwind_run(
            &proj,
            &uri,
            &["scan", "--mode", "vendored", "--yes", "--json"],
        );
        let env = common::parse_json_envelope(&stdout);
        let events = gem_events(&env);
        assert!(
            events.contains(&format!("skipped/{PATCHED_IN_OTHER_MODE}"))
                && !events.iter().any(|e| e.starts_with("failed/")),
            "{events:?}\n{env}\nstderr:\n{stderr}"
        );
        assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
        assert_eq!(env["status"], "success", "{env}");
        let skip = env["events"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| e["errorCode"] == PATCHED_IN_OTHER_MODE)
            .expect("the skip");
        let why = skip["reason"].as_str().unwrap_or_default();
        assert!(
            why.contains("patched in hosted mode")
                && why.contains("Gemfile")
                && why.contains(UUID)
                && !why.contains("native extension"),
            "{skip}"
        );
        assert_eq!(read_pair(&proj), pair_before, "the hosted pin stays");
        assert!(!proj.join(".socket").join("vendor").exists());
        assert!(snapshot(&home) == home_before, "the install is untouched");
    }

    // A human run: no error, and nothing of the gem is left to patch.
    let (code, stdout, stderr) = unwind_run(&proj, &uri, &["scan", "--mode", "vendored", "--yes"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let shown = format!("{stdout}\n{stderr}");
    assert!(!shown.contains("rror"), "{shown}");
    assert!(shown.contains("Nothing left to patch"), "{shown}");
    assert!(shown.contains("patched in hosted mode"), "{shown}");
    assert_eq!(read_pair(&proj), pair_before, "the hosted pin stays");

    // `get --mode vendored` reads the same answer.
    let (code, stdout, stderr) = unwind_run(
        &proj,
        &uri,
        &["get", UUID, "--mode", "vendored", "--yes", "--json"],
    );
    let env = common::parse_json_envelope(&stdout);
    assert!(
        gem_events(&env).contains(&format!("skipped/{PATCHED_IN_OTHER_MODE}")),
        "{env}\nstderr:\n{stderr}"
    );
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(read_pair(&proj), pair_before, "the hosted pin stays");
    assert!(!proj.join(".socket").join("vendor").exists());
    assert!(snapshot(&home) == home_before, "the install is untouched");
}

/// #2395, the agent half: a gem in a `group` block that agent mode
/// patched in place (the manifest records the patch and the installed
/// copy holds it) is a skip of the vendored scan as well, and its
/// manifest record stays.
#[tokio::test(flavor = "multi_thread")]
async fn vendored_scan_skips_a_grouped_gem_that_holds_the_patch_in_agent_mode() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let home = vendorable_project(&server, &proj).await;
    declare_in_group(&proj);
    let gem_dir = agent_patched_install(&proj, &home);
    let uri = server.uri();
    let pair_before = read_pair(&proj);
    let manifest_path = proj.join(".socket").join("manifest.json");
    let manifest_before = std::fs::read_to_string(&manifest_path).unwrap();

    for run in ["first run", "second run"] {
        let args = ["scan", "--mode", "vendored", "--yes", "--json"];
        let (code, stdout, stderr) = unwind_run(&proj, &uri, &args);
        let env = common::parse_json_envelope(&stdout);
        let events = gem_events(&env);
        assert!(
            events.contains(&format!("skipped/{PATCHED_IN_OTHER_MODE}"))
                && !events.iter().any(|e| e.starts_with("failed/")),
            "{run}: {events:?}\n{env}\nstderr:\n{stderr}"
        );
        assert_eq!(code, 0, "{run}: {env}\nstderr:\n{stderr}");
        assert!(
            env.to_string().contains("patched in agent mode"),
            "{run}: {env}"
        );
        assert_eq!(read_pair(&proj), pair_before, "{run}");
        assert!(!proj.join(".socket").join("vendor").exists(), "{run}");
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            manifest_before,
            "{run}: the agent record stays"
        );
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{run}");
    }
}

/// The other side of #2395: a gem in a `group` block that does not hold
/// the selected patch everywhere is still refused for its declaration,
/// and the run still fails: an upstream install with no pin and no
/// record; a hosted pin whose installed copy is still the upstream gem; a
/// hosted pin with an unpatched copy in the tree of another Ruby; a
/// hosted pin of an earlier patch than the one the scan selects; a hosted
/// pin on a checkout with no gem installed (refused without fetching the
/// patch view).
#[tokio::test(flavor = "multi_thread")]
async fn vendored_scan_still_refuses_a_grouped_gem_that_is_not_patched() {
    for case in [
        "no pin",
        "hosted pin over an upstream install",
        "hosted pin, one of two copies unpatched",
        "hosted pin of an earlier patch",
        "hosted pin, gem not installed",
    ] {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let home = vendorable_project(&server, &proj).await;
        declare_in_group(&proj);
        let uri = server.uri();
        let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
        let mut left = UPSTREAM_LIB;
        if case != "no pin" {
            let (code, _, stderr) =
                common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
            assert_eq!(code, 0, "{case}: hosted scan:\n{stderr}");
            std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
            assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{case}: premise");
            left = PATCHED_LIB;
        }
        match case {
            "hosted pin over an upstream install" => {
                // The gem as it is before the pinned build is installed.
                std::fs::write(gem_dir.join("lib").join("stale_probe_gem.rb"), UPSTREAM_LIB)
                    .unwrap();
                left = UPSTREAM_LIB;
            }
            "hosted pin, one of two copies unpatched" => {
                install_real_gem(&home.with_file_name("3.2.0"), UPSTREAM_LIB);
            }
            "hosted pin of an earlier patch" => {
                server.reset().await;
                mount_newer_patch(&server).await;
            }
            "hosted pin, gem not installed" => std::fs::remove_dir_all(&home).unwrap(),
            _ => {}
        }
        let pair_before = read_pair(&proj);
        let views_before = view_requests(&server).await;

        let (code, stdout, stderr) = unwind_run(
            &proj,
            &uri,
            &["scan", "--mode", "vendored", "--yes", "--json"],
        );
        let env = common::parse_json_envelope(&stdout);
        let events = gem_events(&env);
        assert!(
            events
                .iter()
                .any(|e| *e == format!("failed/{DECLARATION_NOT_EDITABLE}")),
            "{case}: {events:?}\n{env}\nstderr:\n{stderr}"
        );
        assert!(
            !env.to_string().contains(PATCHED_IN_OTHER_MODE),
            "{case}: {env}"
        );
        assert_ne!(code, 0, "{case}: {env}");
        assert_eq!(read_pair(&proj), pair_before, "{case}");
        let scan_views = view_requests(&server).await - views_before;
        // `get <uuid>` raises the refusal before its engine, in the one
        // shape it has for a refused patch, whether or not a copy is
        // installed.
        if case.starts_with("hosted pin") && case != "hosted pin of an earlier patch" {
            let (code, stdout, stderr) = unwind_run(
                &proj,
                &uri,
                &["get", UUID, "--mode", "vendored", "--yes", "--json"],
            );
            let env = common::parse_json_envelope(&stdout);
            assert_eq!(code, 1, "{case}: get: {env}\nstderr:\n{stderr}");
            assert_eq!(env["status"], "error", "{case}: get: {env}");
            assert_eq!(
                env["error"]["code"], DECLARATION_NOT_EDITABLE,
                "{case}: get: {env}"
            );
            assert_eq!(read_pair(&proj), pair_before, "{case}: get");
        }
        if case == "hosted pin, gem not installed" {
            // Nothing to judge by the patch view: refused before any fetch.
            assert_eq!(scan_views, 0, "{case}");
        } else {
            assert_eq!(installed_lib(&gem_dir), left, "{case}");
        }
        assert!(
            !proj.join(".socket").join("vendor").exists(),
            "{case}: nothing is vendored"
        );
    }
}

// ── bootsnap's load path cache (#2605) ────────────────────────────────

/// The file the patched gem of the bootsnap tests adds.
const ADDED_FILE: &str = "lib/stale_probe_gem/guard.rb";

/// The fixture project with a stale upstream install, its lock also
/// holding `bootsnap` (when given), and a bootsnap load path cache from
/// before the scan. Returns the gem dir and the cache file.
fn bootsnap_project(proj: &Path, bootsnap: Option<&str>) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(proj).unwrap();
    write_manifest_pair(proj);
    if let Some(version) = bootsnap {
        std::fs::write(
            proj.join("Gemfile"),
            format!(
                "source \"https://rubygems.org\"\ngem \"{DEP}\", \"{DEP_VERSION}\"\n\
                 gem \"bootsnap\", \"{version}\", require: false\n"
            ),
        )
        .unwrap();
        std::fs::write(
            proj.join("Gemfile.lock"),
            format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    bootsnap ({version})\n      \
                 msgpack (~> 1.2)\n    msgpack (1.7.2)\n    {DEP} ({DEP_VERSION})\n\n\
                 PLATFORMS\n  ruby\n\nDEPENDENCIES\n  bootsnap (= {version})\n  \
                 {DEP} (= {DEP_VERSION})\n\nBUNDLED WITH\n   2.5.22\n"
            ),
        )
        .unwrap();
    }
    let gem_dir = install_real_gem(&project_home(proj), UPSTREAM_LIB);
    let cache_dir = proj.join("tmp").join("cache").join("bootsnap");
    // The compiled-code cache beside it goes by each file's mtime and size.
    std::fs::create_dir_all(cache_dir.join("compile-cache-iseq")).unwrap();
    let cache = cache_dir.join("load-path-cache");
    std::fs::write(&cache, b"listed before the scan").unwrap();
    (gem_dir, cache)
}

/// A patched gem of the fixture that adds [`ADDED_FILE`], served by the
/// mock patch API and registry.
async fn serve_gem_that_adds_a_file(server: &MockServer) {
    let patched = real_gem_with(
        PATCHED_LIB,
        "ruby",
        &[(ADDED_FILE, "# added by the patch\n")],
    );
    mount_api_for(server, None, &sha256_of(&patched)).await;
    serve_patched_gem(server, patched).await;
}

/// #2605: the hosted refresh replaces the installed gem in the directory
/// bootsnap listed before the scan. When the patched gem adds a file, a
/// project on bootsnap 1.17.0 or older does not boot over that list, so
/// the scan removes it and says so, as an agent-mode `apply` does.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_that_adds_a_file_removes_the_stale_bootsnap_cache() {
    let server = MockServer::start().await;
    serve_gem_that_adds_a_file(&server).await;
    let uri = server.uri();
    for bootsnap in ["1.16.0", "1.17.0"] {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, cache) = bootsnap_project(&proj, Some(bootsnap));

        let (code, stdout, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{env}");
        assert!(
            gem_dir.join(ADDED_FILE).is_file(),
            "the patch's file: {env}"
        );
        assert!(
            !cache.exists(),
            "bootsnap {bootsnap}: the list from before the scan is removed: {env}"
        );
        assert!(
            cache.parent().unwrap().join("compile-cache-iseq").is_dir(),
            "the compiled-code cache stays"
        );
        let warned = warnings_with_code(&env, "gem_bootsnap_cache_stale");
        assert_eq!(warned.len(), 1, "{env}");
        assert!(
            warned[0].contains(&format!("the project's bootsnap {bootsnap}"))
                && warned[0].contains(&format!("Removed {}", cache.display()))
                && warned[0].contains("1.17.1 or later"),
            "{warned:?}"
        );
        assert_eq!(env["status"], "success", "a warning, not a failure: {env}");

        // A re-scan replaces nothing, so a cache bootsnap wrote since stays.
        std::fs::write(&cache, b"listed after the scan").unwrap();
        let (code, stdout, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
        assert!(cache.exists(), "{env}");
        assert!(
            warnings_with_code(&env, "gem_bootsnap_cache_stale").is_empty(),
            "{env}"
        );
    }
}

/// The human run prints the same warning once, on stderr.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_that_adds_a_file_names_the_bootsnap_cache_in_human_output() {
    let server = MockServer::start().await;
    serve_gem_that_adds_a_file(&server).await;
    let uri = server.uri();
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let (_, cache) = bootsnap_project(&proj, Some("1.17.0"));

    let (code, _, stderr) = common::run_with_env(&proj, &scan_args(&proj, &uri, &[]), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!cache.exists(), "{stderr}");
    // A terminal-less run keeps one line per warning.
    assert_eq!(
        stderr.matches("the project's bootsnap 1.17.0").count(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("Removed {}", cache.display())),
        "{stderr}"
    );
}

/// The cache is left alone when nothing needs it gone: a bootsnap that
/// falls back to Ruby's own lookup (1.17.1 and later), a lock without
/// bootsnap, a patched gem that only changes a file, and a dry run.
#[tokio::test(flavor = "multi_thread")]
async fn refresh_keeps_a_bootsnap_cache_that_is_not_at_risk() {
    let adds = MockServer::start().await;
    serve_gem_that_adds_a_file(&adds).await;
    let changes = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&changes, None, &sha256_of(&patched)).await;
    serve_patched_gem(&changes, patched).await;

    // `(case, server, bootsnap in the lock, extra flags, refreshed)`.
    let cases: [(&str, &MockServer, Option<&str>, &[&str], bool); 4] = [
        ("bootsnap 1.17.1", &adds, Some("1.17.1"), &[], true),
        ("no bootsnap", &adds, None, &[], true),
        ("a changed file only", &changes, Some("1.17.0"), &[], true),
        ("a dry run", &adds, Some("1.17.0"), &["--dry-run"], false),
    ];
    for (case, server, bootsnap, extra, refreshed) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let (gem_dir, cache) = bootsnap_project(&proj, bootsnap);
        let uri = server.uri();
        let mut flags = vec!["--json"];
        flags.extend_from_slice(extra);
        let (code, stdout, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &flags), &[]);
        let env = common::parse_json_envelope(&stdout);
        assert_eq!(code, 0, "{case}: {env}\nstderr:\n{stderr}");
        assert_eq!(
            installed_lib(&gem_dir) == PATCHED_LIB,
            refreshed,
            "{case}: {env}"
        );
        assert_eq!(
            std::fs::read(&cache).ok().as_deref(),
            Some(&b"listed before the scan"[..]),
            "{case}: the cache is as it was: {env}"
        );
        assert!(
            warnings_with_code(&env, "gem_bootsnap_cache_stale").is_empty(),
            "{case}: {env}"
        );
    }
}

/// #2500: a hosted `rollback` or `remove` stopped while it brings the
/// installed gem back to the upstream build (a download here; minutes of
/// native build for puma or nokogiri) must leave a project the next run
/// can finish. The unwind refreshes the gem home first and writes the
/// restored `Gemfile` and `Gemfile.lock` last, so a killed run leaves the
/// hosted pins where they were: the app still loads the patch its lock
/// names, and the same command run again restores the pair and the gem.
/// Written the other way round, the pair was already upstream when the
/// run died, no command found anything to undo, and `bundle pristine`
/// failed on the checksum of the patched archive.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_killed_during_the_gem_refresh_is_finished_by_the_next_run() {
    use std::time::{Duration, Instant};
    for command in HOSTED_UNWINDS {
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        // The upstream gem's download hangs: the refresh is under way for
        // as long as the run lives.
        let download = format!("/upstream/gems/{DEP}-{DEP_VERSION}.gem");
        Mock::given(method("GET"))
            .and(path(format!("/upstream/info/{DEP}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "---\n{DEP_VERSION} |checksum:{}\n",
                sha256_of(&upstream)
            )))
            .mount(&server)
            .await;
        let hung = Mock::given(method("GET"))
            .and(path(download.clone()))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(300)))
            .mount_as_scoped(&server)
            .await;

        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let home = project_home(&proj);
        let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
        let cache = home.join("cache").join(format!("{DEP}-{DEP_VERSION}.gem"));
        let uri = server.uri();
        let (code, _, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        assert_eq!(code, 0, "{command:?}: {stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{command:?}: premise");
        std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
        let pair = |proj: &Path| {
            ["Gemfile", "Gemfile.lock"]
                .map(|file| std::fs::read_to_string(proj.join(file)).unwrap())
        };
        let hosted = pair(&proj);

        // The run, killed once it waits for the upstream gem.
        let mut cmd = common::hermetic_command(&common::binary());
        common::jvm_env::isolate_cli(&mut cmd);
        cmd.args(command)
            .args(["--cwd", proj.to_str().unwrap()])
            .args(["--api-url", &uri, "--org", ORG, "--api-token", "fake"])
            .args(["--patch-server-url", &uri])
            .current_dir(&proj)
            .env("SOCKET_RUBYGEMS_URL", format!("{uri}/upstream"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = cmd.spawn().expect("spawn socket-patch");
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let asked = server
                .received_requests()
                .await
                .unwrap_or_default()
                .iter()
                .any(|request| request.url.path() == download);
            if asked {
                break;
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("{command:?}: the run exited ({status}) before it refreshed the gem");
            }
            assert!(
                Instant::now() < deadline,
                "{command:?}: the refresh never started"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        child.kill().unwrap();
        child.wait().unwrap();

        // The killed run owes everything, and the project says so: the
        // pins are still in the pair, over the patched gem they name.
        assert_eq!(
            pair(&proj),
            hosted,
            "{command:?}: the killed run left the hosted pair as it was"
        );
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{command:?}");

        // The same command again finishes the job.
        drop(hung);
        serve_upstream_gem(&server, &upstream).await;
        let (code, stdout, stderr) = unwind_run(&proj, &uri, command);
        assert_eq!(code, 0, "{command:?}:\n{stdout}\n{stderr}");
        let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        assert!(
            !lock.contains("/patch-registry/"),
            "{command:?}: the lock is back on upstream:\n{lock}"
        );
        assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "{command:?}");
        assert_eq!(std::fs::read(&cache).unwrap(), upstream, "{command:?}");
        assert!(
            !home.join(".socket-patch-refresh").exists(),
            "{command:?}: no stage directory is left in the gem home"
        );
    }
}

/// The upstream gem's download, which appends `line` to `gemfile` before
/// it answers: an edit made while the unwind refreshes the gem home.
struct EditsGemfile {
    gemfile: PathBuf,
    line: &'static str,
    gem: Vec<u8>,
}

impl wiremock::Respond for EditsGemfile {
    fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
        let mut text = std::fs::read_to_string(&self.gemfile).unwrap();
        if !text.contains(self.line) {
            text.push_str(self.line);
            std::fs::write(&self.gemfile, text).unwrap();
        }
        ResponseTemplate::new(200).set_body_raw(self.gem.clone(), "application/octet-stream")
    }
}

/// The refresh runs before the restored files are written (#2500), so the
/// write can still be refused after it: here the `Gemfile` is edited while
/// the upstream gem downloads. The run fails without writing over the
/// edit, and says what it left: the gem it replaced is the upstream build
/// under a lock that still pins the patch, and the same command finishes.
/// It does not call the gem "back on its upstream registry entry". The
/// second run restores the pair, keeps the edit, and has nothing left to
/// refresh.
#[tokio::test(flavor = "multi_thread")]
async fn hosted_unwind_refused_after_the_gem_refresh_says_what_it_replaced() {
    const EDIT: &str = "gem \"rake\"\n";
    for (command, json) in [(HOSTED_UNWINDS[0], true), (HOSTED_UNWINDS[1], false)] {
        let server = MockServer::start().await;
        let (patched, upstream) = (real_gem(PATCHED_LIB), real_gem(UPSTREAM_LIB));
        mount_api_for(&server, None, &sha256_of(&patched)).await;
        serve_patched_gem(&server, patched.clone()).await;
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        write_manifest_pair(&proj);
        let home = project_home(&proj);
        let gem_dir = install_real_gem(&home, UPSTREAM_LIB);
        // An archive in Bundler's cache dir: the scan makes it the patched
        // gem, and the unwind's refresh the upstream one again.
        let committed = proj
            .join("vendor")
            .join("cache")
            .join(format!("{DEP}-{DEP_VERSION}.gem"));
        std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
        std::fs::write(&committed, &upstream).unwrap();
        Mock::given(method("GET"))
            .and(path(format!("/upstream/info/{DEP}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "---\n{DEP_VERSION} |checksum:{}\n",
                sha256_of(&upstream)
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/upstream/gems/{DEP}-{DEP_VERSION}.gem")))
            .respond_with(EditsGemfile {
                gemfile: proj.join("Gemfile"),
                line: EDIT,
                gem: upstream.clone(),
            })
            .mount(&server)
            .await;
        let uri = server.uri();
        let (code, _, stderr) =
            common::run_with_env(&proj, &scan_args(&proj, &uri, &["--json"]), &[]);
        assert_eq!(code, 0, "{command:?}: {stderr}");
        assert_eq!(installed_lib(&gem_dir), PATCHED_LIB, "{command:?}: premise");
        std::fs::write(proj.join("Gemfile.lock"), converged_lock(&uri)).unwrap();
        let hosted_gemfile = std::fs::read_to_string(proj.join("Gemfile")).unwrap();

        let mut args = command.to_vec();
        if json {
            args.push("--json");
        }
        let (code, stdout, stderr) = unwind_run(&proj, &uri, &args);
        assert_eq!(code, 1, "{command:?}:\n{stdout}\n{stderr}");
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            format!("{hosted_gemfile}{EDIT}"),
            "{command:?}: the edit is not written over"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
            converged_lock(&uri),
            "{command:?}: the lock still pins the patch"
        );
        assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "{command:?}");
        let said = if json { &stdout } else { &stderr };
        assert!(
            said.contains("changed on disk"),
            "{command:?}: the refusal:\n{stdout}\n{stderr}"
        );
        for needle in [
            "now hold their upstream builds while the project's files still pin the patched ones",
            "run the same command again to finish the restore",
        ] {
            assert!(
                said.contains(needle),
                "{command:?}: missing {needle:?}:\n{stdout}\n{stderr}"
            );
        }
        assert!(
            !format!("{stdout}{stderr}").contains("is back on its upstream registry entry")
                && !format!("{stdout}{stderr}").contains("upstream_gem_stale_install"),
            "{command:?}: nothing was restored:\n{stdout}\n{stderr}"
        );
        // The archive the refresh replaced is not called a patched one
        // either (the restore's own `upstream_gem_stale_cache`).
        assert_eq!(std::fs::read(&committed).unwrap(), upstream, "{command:?}");
        assert!(
            !format!("{stdout}{stderr}").contains("upstream_gem_stale_cache")
                && !format!("{stdout}{stderr}").contains("non-upstream"),
            "{command:?}: no stale archive is left:\n{stdout}\n{stderr}"
        );
        if json {
            let env: serde_json::Value = serde_json::from_str(&stdout)
                .unwrap_or_else(|e| panic!("not JSON: {e}\n{stdout}\n{stderr}"));
            assert_eq!(
                details_with_code(&env, "upstream_gem_refreshed_restore_unwritten").len(),
                1,
                "{env}"
            );
            assert!(
                !details_with_code(&env, "upstream_gem_install_refreshed").is_empty(),
                "what the run replaced is still listed: {env}"
            );
        }

        // The same command again: the pair is restored around the edit.
        let (code, stdout, stderr) = unwind_run(&proj, &uri, command);
        assert_eq!(code, 0, "{command:?}:\n{stdout}\n{stderr}");
        let gemfile = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
        assert!(
            gemfile.ends_with(EDIT) && !gemfile.contains("/patch-registry/"),
            "{command:?}:\n{gemfile}"
        );
        let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        assert!(!lock.contains("/patch-registry/"), "{command:?}:\n{lock}");
        assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB, "{command:?}");
    }
}

/// The monorepo of #2921: `services/api/Gemfile` loads the root Gemfile
/// with `eval_gemfile` and keeps a lock and a gem home of its own. The
/// root's hosted scan has wired the gem, and `bundle install` has brought
/// the nested lock to the patch source (it keeps the upstream copy it had
/// already installed). Returns the monorepo root, the nested project and
/// the gem dir in the nested project's own gem home.
async fn nested_project_on_the_roots_patch_source(
    tmp: &Path,
    api: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let mono = tmp.join("mono");
    let nested = mono.join("services").join("api");
    std::fs::create_dir_all(&nested).unwrap();
    // A checkout: a loaded manifest above the project is read only inside
    // the repository.
    std::fs::create_dir(mono.join(".git")).unwrap();
    write_manifest_pair(&mono);
    let (code, stdout, stderr) = hosted_scan_json(&mono, api);
    assert_eq!(code, 0, "the root scan:\n{stdout}\n{stderr}");
    assert!(
        std::fs::read_to_string(mono.join("Gemfile"))
            .unwrap()
            .contains("/patch-registry/"),
        "the root Gemfile names the patch source (test premise)"
    );
    std::fs::write(mono.join("Gemfile.lock"), converged_lock(api)).unwrap();
    std::fs::write(nested.join("Gemfile"), "eval_gemfile \"../../Gemfile\"\n").unwrap();
    std::fs::write(nested.join("Gemfile.lock"), converged_lock(api)).unwrap();
    let gem_dir = install_real_gem(&project_home(&nested), UPSTREAM_LIB);
    (mono, nested, gem_dir)
}

/// #2921: once the nested lock takes a gem from the patch source the root
/// Gemfile gives it, the copy Bundler had already installed in the nested
/// project's own gem home is the nested project's to replace. The nested
/// scan used to leave the gem to the root project and never looked at the
/// copy, so the app kept loading the unpatched gem and no run said so.
#[tokio::test(flavor = "multi_thread")]
async fn nested_project_scan_replaces_the_stale_copy_of_a_gem_the_loaded_gemfile_wires() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let uri = server.uri();
    let (mono, nested, gem_dir) = nested_project_on_the_roots_patch_source(tmp.path(), &uri).await;
    let root_gemfile = std::fs::read(mono.join("Gemfile")).unwrap();
    let nested_gemfile = std::fs::read(nested.join("Gemfile")).unwrap();

    let (code, stdout, stderr) = hosted_scan_json(&nested, &uri);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(
        stale_warnings(&env).is_empty(),
        "nothing is left stale: {env}"
    );
    let notes = warnings_with_code(&env, "redirect_gem_install_refreshed");
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&gem_dir.display().to_string())),
        "the nested copy is reported replaced: {env}"
    );
    assert_eq!(installed_lib(&gem_dir), PATCHED_LIB);
    let leaf = format!("{DEP}-{DEP_VERSION}");
    assert_eq!(
        std::fs::read(
            project_home(&nested)
                .join("cache")
                .join(format!("{leaf}.gem"))
        )
        .unwrap(),
        patched,
        "the archive RubyGems reinstalls from is the patched one"
    );
    // The manifests and the lock are the loaded project's wiring: untouched.
    assert_eq!(std::fs::read(mono.join("Gemfile")).unwrap(), root_gemfile);
    assert_eq!(
        std::fs::read(nested.join("Gemfile")).unwrap(),
        nested_gemfile
    );
    assert_eq!(
        std::fs::read_to_string(nested.join("Gemfile.lock")).unwrap(),
        converged_lock(&uri)
    );

    // A re-scan has nothing left to replace or to warn about.
    let (code, stdout, stderr) = hosted_scan_json(&nested, &uri);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert!(
        warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "{env}"
    );
}

/// #2908: once the root project's scan has wired a gem and the nested
/// lock takes it from that patch source, the gem is on its hosted patch
/// in the nested project too. The nested scan used to call it "Not
/// hosted ... no lockfile entry pinning it could be rewritten", repeat a
/// remedy that had already been followed (the root scan, then `bundle
/// install`), and count its advisories as left to patch, on every run.
#[tokio::test(flavor = "multi_thread")]
async fn nested_project_scan_reports_a_gem_the_loaded_gemfile_wires_as_hosted() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    // The patch fixes one advisory, so the closing count has something
    // to count.
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{ "purl": PURL, "patches": [{
                "uuid": UUID, "purl": PURL, "tier": "free",
                "cveIds": ["CVE-2026-0001"], "ghsaIds": [], "severity": "high",
                "title": "gem stale-install fixture"
            }] }],
            "canAccessPaidPatches": false,
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched).await;
    let tmp = tempfile::tempdir().unwrap();
    let uri = server.uri();
    let (_mono, nested, _gem_dir) =
        nested_project_on_the_roots_patch_source(tmp.path(), &uri).await;

    // Every run says the same: the first, which also replaces the stale
    // copy in the nested gem home, and the ones after it.
    for run in ["first scan", "re-scan"] {
        for dry_run in [false, true] {
            let what = format!("{run}, dry_run={dry_run}");
            let dry: &[&str] = if dry_run { &["--dry-run"] } else { &[] };

            let json = [&["--json"], dry].concat();
            let args = scan_args(&nested, &uri, &json);
            let (code, stdout, stderr) = common::run_with_env(&nested, &args, &[]);
            let env = common::parse_json_envelope(&stdout);
            assert_eq!(code, 0, "{what}: {env}\nstderr:\n{stderr}");
            let events: Vec<(&str, &str, &str)> = env["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|event| {
                    (
                        event["action"].as_str().unwrap(),
                        event["purl"].as_str().unwrap(),
                        event["errorCode"].as_str().unwrap_or_default(),
                    )
                })
                .collect();
            assert_eq!(
                events,
                [("skipped", PURL, "redirect_gem_loaded_project_owns_gem")],
                "{what}: the gem is the loaded project's, not an unpinned patch: {env}"
            );
            assert!(
                env["events"][0]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("already on its hosted patch"),
                "{what}: {env}"
            );
            assert_eq!(
                warnings_with_code(&env, "redirect_gem_loaded_project_owns_gem"),
                [] as [&str; 0],
                "{what}: no remedy is named once it has been followed: {env}"
            );

            // The copy the dry run would replace is still the upstream one.
            let args = scan_args(&nested, &uri, dry);
            let (code, stdout, stderr) = common::run_with_env(&nested, &args, &[]);
            assert_eq!(code, 0, "{what}:\n{stdout}\n{stderr}");
            assert!(
                stdout.contains("1 package is already on hosted patches; nothing to rewrite."),
                "{what}: the summary counts the gem as hosted:\n{stdout}\n{stderr}"
            );
            for gone in [
                "Not hosted",
                "No patches could be switched to hosted",
                "no lockfile entry pinning it could be rewritten",
                "Run the hosted scan in the project of",
            ] {
                assert!(
                    !stdout.contains(gone) && !stderr.contains(gone),
                    "{what}: {gone:?} is not said of a gem on its patch:\n{stdout}\n{stderr}"
                );
            }
            assert!(
                stdout.contains("Nothing left to patch."),
                "{what}: the gem's advisory is not counted as left:\n{stdout}\n{stderr}"
            );
        }
    }

    // Do no harm: a nested lock that names the patch registry under
    // another grant than the root Gemfile does is not in step with it (a
    // frozen install there finds the sources changed), so `bundle
    // install` is still ahead. The gem is not called hosted, and the
    // warning that names the way on is given as before.
    let lock = std::fs::read_to_string(nested.join("Gemfile.lock")).unwrap();
    let rotated = lock.replace(&format!("/{TOKEN}/"), "/an-earlier-grant/");
    assert_ne!(rotated, lock, "the lock names the grant (test premise)");
    std::fs::write(nested.join("Gemfile.lock"), &rotated).unwrap();
    let (code, stdout, stderr) = hosted_scan_json(&nested, &uri);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(
        env["events"][0]["errorCode"], "redirect_unconfirmed",
        "a lock on another grant is not in place: {env}"
    );
    let warned = warnings_with_code(&env, "redirect_gem_loaded_project_owns_gem");
    assert_eq!(warned.len(), 1, "{env}");
    assert!(
        warned[0].contains("run `bundle install` here"),
        "{warned:?}"
    );
    assert_eq!(
        std::fs::read_to_string(nested.join("Gemfile.lock")).unwrap(),
        rotated,
        "the scan leaves the nested lock to Bundler"
    );
}

/// #2921, the other half of the guard: a copy the run may not replace
/// (`--no-gem-install-refresh`) is flagged `redirect_gem_stale_install`
/// with the files to remove, in `--json` and in the human run.
#[tokio::test(flavor = "multi_thread")]
async fn nested_project_scan_flags_the_stale_copy_it_does_not_replace() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched).await;
    let tmp = tempfile::tempdir().unwrap();
    let uri = server.uri();
    let (_mono, nested, gem_dir) = nested_project_on_the_roots_patch_source(tmp.path(), &uri).await;

    let args = scan_args(&nested, &uri, &["--json", "--no-gem-install-refresh"]);
    let (code, stdout, stderr) = common::run_with_env(&nested, &args, &[]);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    let stale = stale_warnings(&env);
    assert_eq!(stale.len(), 1, "{env}");
    assert!(
        stale[0].contains(&gem_dir.display().to_string()),
        "{stale:?}"
    );
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);

    let args = scan_args(&nested, &uri, &["--no-gem-install-refresh"]);
    let (code, _, stderr) = common::run_with_env(&nested, &args, &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("still unpatched"),
        "the human run names the stale copy:\n{stderr}"
    );
}

/// #2921, do no harm: before `bundle install` has brought the nested lock
/// to the patch source, the lock still pins the upstream gem, and the
/// upstream copy in the nested gem home is what it asks for. The nested
/// scan leaves it alone and says nothing about it.
#[tokio::test(flavor = "multi_thread")]
async fn nested_project_scan_leaves_the_copy_of_a_lock_still_on_upstream() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched).await;
    let tmp = tempfile::tempdir().unwrap();
    let uri = server.uri();
    let (mono, nested, gem_dir) = nested_project_on_the_roots_patch_source(tmp.path(), &uri).await;
    // The nested lock as it was before the root scan.
    let scratch = tmp.path().join("pristine");
    std::fs::create_dir_all(&scratch).unwrap();
    write_manifest_pair(&scratch);
    std::fs::copy(scratch.join("Gemfile.lock"), nested.join("Gemfile.lock")).unwrap();
    let lock_before = std::fs::read(nested.join("Gemfile.lock")).unwrap();
    let _ = mono;

    let (code, stdout, stderr) = hosted_scan_json(&nested, &uri);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(
        warnings_with_code(&env, "redirect_gem_loaded_project_owns_gem").len(),
        1,
        "{env}"
    );
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert!(
        warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "{env}"
    );
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
    assert_eq!(
        std::fs::read(nested.join("Gemfile.lock")).unwrap(),
        lock_before
    );
}

/// #2921, do no harm: the root project was rolled back (its pair is on
/// the upstream gem again) and the nested lock has not followed yet. The
/// next `bundle install` takes the nested lock off the patch source, so
/// the nested scan does not bring the installed copy to it.
#[tokio::test(flavor = "multi_thread")]
async fn nested_project_scan_leaves_the_copy_once_the_loaded_project_is_off_the_patch() {
    let server = MockServer::start().await;
    let patched = real_gem(PATCHED_LIB);
    mount_api_for(&server, None, &sha256_of(&patched)).await;
    serve_patched_gem(&server, patched).await;
    let tmp = tempfile::tempdir().unwrap();
    let uri = server.uri();
    let (mono, nested, gem_dir) = nested_project_on_the_roots_patch_source(tmp.path(), &uri).await;
    write_manifest_pair(&mono);

    let (code, stdout, stderr) = hosted_scan_json(&nested, &uri);
    let env = common::parse_json_envelope(&stdout);
    assert_eq!(code, 0, "{env}\nstderr:\n{stderr}");
    assert_eq!(
        warnings_with_code(&env, "redirect_gem_loaded_project_owns_gem").len(),
        1,
        "{env}"
    );
    assert!(stale_warnings(&env).is_empty(), "{env}");
    assert!(
        warnings_with_code(&env, "redirect_gem_install_refreshed").is_empty(),
        "{env}"
    );
    assert_eq!(installed_lib(&gem_dir), UPSTREAM_LIB);
    assert_eq!(
        std::fs::read_to_string(nested.join("Gemfile.lock")).unwrap(),
        converged_lock(&uri)
    );
}
