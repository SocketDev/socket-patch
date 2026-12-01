//! `scan --mode agent` and a gem that only a `gem env` home holds (#2313).
//!
//! Under an explicit Bundler `path` the project's gems are installed into
//! that path, and a gem in the system gems (an rbenv or asdf home,
//! `~/.gem`) is another project's: Bundler never loads it for this one,
//! and the apply step leaves it alone. The scan's crawl still finds it, so
//! the scan must not select it either: its patch would be downloaded and
//! recorded for the apply step to report as not installed, which fails a
//! run that matched nothing else.
//!
//!   * a gem the project's lock does not list is no candidate: it is not
//!     queried, nothing is downloaded or recorded, and the run exits 0;
//!   * a gem the lock lists stays one (a fresh clone before
//!     `bundle install`): its record is kept and the apply step reports it
//!     as not installed on this host, exit 0;
//!   * a default gem (its spec under `specifications/default/`) is loaded
//!     from the system home under any path, so it is still patched there.
//!
//! Unix-only: the `gem env` home comes from a fake `gem` binary on PATH.

#![cfg(unix)]

use std::path::{Path, PathBuf};

use base64::Engine;
use wiremock::matchers::{body_string_contains, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::scan_fixture::{api_args, batch_bodies, mount_empty_batch, recorded, ORG_SLUG, UUID};
use crate::common::envelope::{event_purls, has_event, parse_json_envelope};
use crate::common::hermetic::{self, Extra};
use crate::common::{binary, git_sha256, hermetic_command, jvm_env};

const RACK: &str = "pkg:gem/rack@3.1.0";
const RACK_RUBY: &str = "pkg:gem/rack@3.1.0?platform=ruby";

const ORIGINAL: &[u8] = b"module Rack\n  VERSION = 'VULNERABLE'\nend\n";
const PATCHED: &[u8] = b"module Rack\n  VERSION = 'VULNERABLE'\nend\n# SOCKET-PATCHED\n";

/// Stage `<home>/gems/<name>-<version>/lib/<name>.rb` = `bytes` plus the
/// `specifications/` marker of a gem home; returns the staged file.
fn stage_gem(home: &Path, name: &str, version: &str, bytes: &[u8]) -> PathBuf {
    let file = home
        .join("gems")
        .join(format!("{name}-{version}"))
        .join("lib")
        .join(format!("{name}.rb"));
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, bytes).unwrap();
    std::fs::create_dir_all(home.join("specifications")).unwrap();
    file
}

struct Fixture {
    project: tempfile::TempDir,
    /// `rack-3.1.0/lib/rack.rb` in the `gem env` home.
    home_file: PathBuf,
}

/// A project whose Bundler `path` is `bundle-store` (exported as
/// `BUNDLE_PATH` by [`scan`]), with `rack 3.1.0` in the `gem env` home
/// `gem-home` that a fake `gem` reports. `lock` is the `specs:` lines of
/// its `Gemfile.lock`.
fn build_fixture(lock: &[&str]) -> Fixture {
    use std::os::unix::fs::PermissionsExt;
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    std::fs::write(root.join("Gemfile"), "source \"https://rubygems.org\"\n").unwrap();
    let specs: String = lock.iter().map(|spec| format!("    {spec}\n")).collect();
    std::fs::write(
        root.join("Gemfile.lock"),
        format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n\nBUNDLED WITH\n   2.5.22\n"
        ),
    )
    .unwrap();

    let home = root.join("gem-home");
    let home_file = stage_gem(&home, "rack", "3.1.0", ORIGINAL);

    let bin_dir = root.join("fake-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let gem = bin_dir.join("gem");
    std::fs::write(
        &gem,
        format!(
            "#!/bin/sh\nif [ \"$1\" = env ] && [ \"$2\" = gemdir ]; then\n  printf '%s\\n' \"{}\"\n  exit 0\nfi\nexit 1\n",
            home.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&gem, std::fs::Permissions::from_mode(0o755)).unwrap();
    Fixture { project, home_file }
}

/// The patch API: `rack 3.1.0` has one free patch, offered only to a batch
/// query that names the gem. Any other query finds nothing.
async fn mount_rack_patch(mock: &MockServer) {
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG_SLUG}/patches/batch")))
        .and(body_string_contains(RACK))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{
                "purl": RACK,
                "patches": [{
                    "uuid": UUID, "purl": RACK_RUBY, "tier": "free",
                    "cveIds": [], "ghsaIds": [], "severity": "high", "title": "rack",
                }],
            }],
            "canAccessPaidPatches": false,
        })))
        .with_priority(1)
        .mount(mock)
        .await;
    mount_empty_batch(mock).await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG_SLUG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": [{
                "uuid": UUID, "purl": RACK_RUBY, "publishedAt": "2024-01-01T00:00:00Z",
                "description": "rack", "license": "MIT", "tier": "free", "vulnerabilities": {},
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(mock)
        .await;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG_SLUG}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "uuid": UUID,
            "purl": RACK_RUBY,
            "publishedAt": "2024-01-01T00:00:00Z",
            "files": {
                "lib/rack.rb": {
                    "beforeHash": git_sha256(ORIGINAL),
                    "afterHash": git_sha256(PATCHED),
                    "blobContent": b64(PATCHED),
                    "beforeBlobContent": b64(ORIGINAL),
                }
            },
            "vulnerabilities": {},
            "description": "rack",
            "license": "MIT",
            "tier": "free",
        })))
        .mount(mock)
        .await;
}

/// Run `socket-patch <command> --ecosystems gem --cwd <project> <args>` in
/// the hermetic env with the ambient `BUNDLE_*` scrubbed, PATH = the
/// fake-gem bin dir only, and `BUNDLE_PATH` naming the project's store.
fn run(fx: &Fixture, command: &str, args: &[&str]) -> (i32, String, String) {
    let root = fx.project.path();
    let mut cmd = hermetic_command(&binary());
    cmd.arg(command)
        .args(["--ecosystems", "gem", "--cwd"])
        .arg(root)
        .args(args);
    jvm_env::isolate_cli(&mut cmd);
    hermetic::scrub_extra(&mut cmd, &[Extra::Bundle]);
    cmd.env("PATH", root.join("fake-bin"))
        .env("BUNDLE_PATH", root.join("bundle-store"));
    let out = cmd.output().expect("run socket-patch");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// `scan --mode agent <extra>` against the mock API.
fn scan(fx: &Fixture, api_url: &str, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["--mode", "agent"];
    args.extend(api_args(api_url));
    args.extend_from_slice(extra);
    run(fx, "scan", &args)
}

fn manifest_purls(fx: &Fixture) -> Vec<String> {
    let path = fx.project.path().join(".socket").join("manifest.json");
    let Ok(raw) = std::fs::read(&path) else {
        return Vec::new();
    };
    let manifest: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    manifest["patches"]
        .as_object()
        .map(|patches| patches.keys().cloned().collect())
        .unwrap_or_default()
}

async fn queried_rack(mock: &MockServer) -> bool {
    batch_bodies(&recorded(mock).await)
        .iter()
        .any(|body| body.contains(RACK))
}

/// The project's own gem is installed in its path, and `rack` is only in
/// the `gem env` home and not in the lock: another project's copy. The
/// scan does not ask about it, downloads and records nothing, and exits 0;
/// so does the `apply` after it.
#[tokio::test]
async fn foreign_gem_in_a_gem_env_home_is_not_selected() {
    let fx = build_fixture(&["colorize (1.1.0)"]);
    let store = fx.project.path().join("bundle-store");
    stage_gem(&store, "colorize", "1.1.0", b"module Colorize\nend\n");
    let mock = MockServer::start().await;
    mount_rack_patch(&mock).await;

    let (code, stdout, stderr) = scan(&fx, &mock.uri(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(
        env["scannedPackages"], 1,
        "only the project's own gem counts.\nenvelope: {env}"
    );
    assert!(
        !stdout.contains(RACK),
        "the envelope must not name the foreign gem.\nenvelope: {env}"
    );
    let bodies = batch_bodies(&recorded(&mock).await);
    assert!(
        bodies.iter().any(|body| body.contains("colorize")),
        "the project's own gem is still scanned; batch bodies: {bodies:?}"
    );
    assert!(
        !bodies.iter().any(|body| body.contains(RACK)),
        "the foreign gem must not be queried; batch bodies: {bodies:?}"
    );
    assert_eq!(manifest_purls(&fx), Vec::<String>::new());
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);

    let (code, stdout, stderr) = run(&fx, "apply", &["--offline"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// The human run of the same project: no error, no failed apply, and
/// nothing about the foreign gem.
#[tokio::test]
async fn foreign_gem_in_a_gem_env_home_leaves_the_human_run_clean() {
    let fx = build_fixture(&["colorize (1.1.0)"]);
    let store = fx.project.path().join("bundle-store");
    stage_gem(&store, "colorize", "1.1.0", b"module Colorize\nend\n");
    let mock = MockServer::start().await;
    mount_rack_patch(&mock).await;

    let (code, stdout, stderr) = scan(&fx, &mock.uri(), &[]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "output={out}");
    assert!(
        out.contains("No patches available for installed packages."),
        "output={out}"
    );
    assert!(
        !out.contains("rack") && !out.contains("Error:"),
        "output={out}"
    );
    assert!(!queried_rack(&mock).await);
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// A fresh clone before `bundle install`: the lock lists `rack`, the path
/// holds nothing yet, and the `gem env` home has the same version. The
/// gem is the project's, so its patch is still selected and recorded; the
/// apply step writes nothing and reports it as not installed on this host.
#[tokio::test]
async fn locked_gem_not_installed_yet_keeps_its_record() {
    let fx = build_fixture(&["rack (3.1.0)"]);
    let mock = MockServer::start().await;
    mount_rack_patch(&mock).await;

    let (code, stdout, stderr) = scan(&fx, &mock.uri(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert!(queried_rack(&mock).await, "the locked gem is a candidate");
    assert!(
        has_event(&env, "skipped", "package_not_installed", RACK_RUBY),
        "envelope: {env}"
    );
    assert_eq!(env["summary"]["applied"], 0, "envelope: {env}");
    assert_eq!(manifest_purls(&fx), vec![RACK_RUBY.to_string()]);
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);

    // The `apply` a later run does is the same calm skip.
    let (code, stdout, stderr) = run(&fx, "apply", &["--offline"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stderr.contains("not installed on this host (resolved by the project lockfile; skipped)"),
        "stderr={stderr}"
    );
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), ORIGINAL);
}

/// A default gem the lock does not list is still a candidate: Bundler
/// loads it from the system home under any path, and the apply step
/// patches it there.
#[tokio::test]
async fn default_gem_in_a_gem_env_home_is_still_patched() {
    let fx = build_fixture(&["colorize (1.1.0)"]);
    let default_specs = fx
        .project
        .path()
        .join("gem-home")
        .join("specifications")
        .join("default");
    std::fs::create_dir_all(&default_specs).unwrap();
    std::fs::write(default_specs.join("rack-3.1.0.gemspec"), b"").unwrap();
    let mock = MockServer::start().await;
    mount_rack_patch(&mock).await;

    let (code, stdout, stderr) = scan(&fx, &mock.uri(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        event_purls(&env, "applied"),
        vec![RACK_RUBY.to_string()],
        "envelope: {env}"
    );
    assert_eq!(manifest_purls(&fx), vec![RACK_RUBY.to_string()]);
    assert_eq!(std::fs::read(&fx.home_file).unwrap(), PATCHED);
}
