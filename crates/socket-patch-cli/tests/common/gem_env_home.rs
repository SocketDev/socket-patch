//! A Ruby project with an explicit Bundler `path`, beside a `gem env` home
//! that a fake `gem` binary reports, and a mock patch API for its gems.
//! For the suites of #2313: which gems agent mode selects and writes when
//! a gem sits in a gem home Bundler does not load the project's gems from.
//!
//! Pulled in per test binary with
//! `#[path = "../common/gem_env_home.rs"] mod gem_env_home;` beside
//! `mod common;`. Unix-only: the fake `gem` is a shell script.

#![cfg(unix)]
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use base64::Engine;
use wiremock::matchers::{body_string_contains, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common::hermetic::{self, Extra};
use crate::common::{binary, git_sha256, hermetic_command, jvm_env};

/// The org of the mock patch API.
pub const ORG: &str = "test-org";

/// Stage `<home>/gems/<name>-<version>/lib/<name>.rb` = `bytes` plus the
/// `specifications/` marker of a gem home; returns the staged file.
pub fn stage_gem(home: &Path, name: &str, version: &str, bytes: &[u8]) -> PathBuf {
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

/// Make the staged `<name>-<version>` of `home` one of Ruby's default
/// gems: its spec under `specifications/default/`.
pub fn mark_default_gem(home: &Path, name: &str, version: &str) {
    let specs = home.join("specifications").join("default");
    std::fs::create_dir_all(&specs).unwrap();
    std::fs::write(specs.join(format!("{name}-{version}.gemspec")), b"").unwrap();
}

/// The project: a `Gemfile`, a `Gemfile.lock`, the Bundler path
/// `bundle-store` (exported as `BUNDLE_PATH` by [`GemProject::run`]) and
/// the `gem env` home `gem-home`.
pub struct GemProject {
    dir: tempfile::TempDir,
}

impl GemProject {
    /// `lock` is the `specs:` lines of the `Gemfile.lock`
    /// (`"rack (3.1.0)"`). Neither the path nor the home holds a gem yet.
    pub fn new(lock: &[&str]) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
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
        std::fs::create_dir_all(home.join("gems")).unwrap();
        std::fs::create_dir_all(home.join("specifications")).unwrap();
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
        Self { dir }
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    /// Open the `Gemfile.lock` with `section`: a whole source section
    /// (`GIT`, `PATH`) with its `remote:` and `specs:` lines, ending in a
    /// newline.
    pub fn prepend_lock_section(&self, section: &str) {
        let path = self.root().join("Gemfile.lock");
        let lock = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{section}\n{lock}")).unwrap();
    }

    /// The `gem env` home: another project's gems, Ruby's default gems,
    /// and Bundler.
    pub fn home(&self) -> PathBuf {
        self.root().join("gem-home")
    }

    /// The project's Bundler `path`.
    pub fn store(&self) -> PathBuf {
        self.root().join("bundle-store")
    }

    /// Run `socket-patch <command> --ecosystems gem --cwd <project> <args>`
    /// in the hermetic env with the ambient `BUNDLE_*` scrubbed, PATH = the
    /// fake-gem bin dir only, and `BUNDLE_PATH` naming the store.
    pub fn run(&self, command: &[&str], args: &[&str]) -> (i32, String, String) {
        let mut cmd = hermetic_command(&binary());
        cmd.args(command)
            .args(["--ecosystems", "gem", "--cwd"])
            .arg(self.root())
            .args(args);
        jvm_env::isolate_cli(&mut cmd);
        hermetic::scrub_extra(&mut cmd, &[Extra::Bundle]);
        cmd.env("PATH", self.root().join("fake-bin"))
            .env("BUNDLE_PATH", self.store());
        let out = cmd.output().expect("run socket-patch");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }

    /// The keys of `.socket/manifest.json`, sorted; empty with no manifest.
    pub fn manifest_purls(&self) -> Vec<String> {
        let path = self.root().join(".socket").join("manifest.json");
        let Ok(raw) = std::fs::read(&path) else {
            return Vec::new();
        };
        let manifest: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let mut purls: Vec<String> = manifest["patches"]
            .as_object()
            .map(|patches| patches.keys().cloned().collect())
            .unwrap_or_default();
        purls.sort();
        purls
    }
}

/// The flags pointing a run at the mock API with a fake token and [`ORG`].
pub fn api_args(api_url: &str) -> Vec<&str> {
    vec![
        "--api-url",
        api_url,
        "--api-token",
        "fake-token-for-test",
        "--org",
        ORG,
    ]
}

/// One free patch of `lib/<name>.rb` in `<name> <version>`.
pub struct GemPatch {
    pub name: &'static str,
    pub version: &'static str,
    pub uuid: &'static str,
    /// The advisory the patch fixes (`by-ghsa/<id>` serves it).
    pub ghsa: &'static str,
}

impl GemPatch {
    /// The file as published.
    pub fn before(&self) -> Vec<u8> {
        format!("module {}\n  VERSION = 'VULNERABLE'\nend\n", self.name).into_bytes()
    }

    /// The file as patched.
    pub fn after(&self) -> Vec<u8> {
        let mut bytes = self.before();
        bytes.extend_from_slice(b"# SOCKET-PATCHED\n");
        bytes
    }

    /// `pkg:gem/<name>@<version>`.
    pub fn purl(&self) -> String {
        format!("pkg:gem/{}@{}", self.name, self.version)
    }

    /// The record's key: [`Self::purl`] with `?platform=ruby`.
    pub fn record(&self) -> String {
        format!("{}?platform=ruby", self.purl())
    }

    fn search_result(&self) -> serde_json::Value {
        serde_json::json!({
            "uuid": self.uuid, "purl": self.record(), "publishedAt": "2024-01-01T00:00:00Z",
            "description": self.name, "license": "MIT", "tier": "free", "vulnerabilities": {},
        })
    }

    /// Mount the patch API for this patch: the batch lookup offers it only
    /// to a query that names the gem (any other query finds nothing), and
    /// the by-package search, the advisory search and the view serve it.
    pub async fn mount(&self, mock: &MockServer) {
        let found = |patches: serde_json::Value| {
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "patches": patches,
                "canAccessPaidPatches": false,
            }))
        };
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .and(body_string_contains(self.purl()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": [{
                    "purl": self.purl(),
                    "patches": [{
                        "uuid": self.uuid, "purl": self.record(), "tier": "free",
                        "cveIds": [], "ghsaIds": [self.ghsa], "severity": "high",
                        "title": self.name,
                    }],
                }],
                "canAccessPaidPatches": false,
            })))
            .with_priority(1)
            .mount(mock)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": [],
                "canAccessPaidPatches": false,
            })))
            .mount(mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(format!(
                "^/v0/orgs/{ORG}/patches/by-package/.*{}.*$",
                self.name
            )))
            .respond_with(found(serde_json::json!([self.search_result()])))
            .mount(mock)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v0/orgs/{ORG}/patches/by-ghsa/{}",
                self.ghsa
            )))
            .respond_with(found(serde_json::json!([self.search_result()])))
            .mount(mock)
            .await;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let file = format!("lib/{}.rb", self.name);
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/{ORG}/patches/view/{}", self.uuid)))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "uuid": self.uuid,
                "purl": self.record(),
                "publishedAt": "2024-01-01T00:00:00Z",
                "files": {
                    file: {
                        "beforeHash": git_sha256(&self.before()),
                        "afterHash": git_sha256(&self.after()),
                        "blobContent": b64(&self.after()),
                        "beforeBlobContent": b64(&self.before()),
                    }
                },
                "vulnerabilities": {},
                "description": self.name,
                "license": "MIT",
                "tier": "free",
            })))
            .mount(mock)
            .await;
    }
}

/// Every request the mock received.
pub async fn requests(mock: &MockServer) -> Vec<wiremock::Request> {
    mock.received_requests().await.unwrap_or_default()
}

/// Whether some batch lookup named `purl`.
pub async fn batch_queried(mock: &MockServer, purl: &str) -> bool {
    requests(mock).await.iter().any(|r| {
        r.url.path().ends_with("/patches/batch") && String::from_utf8_lossy(&r.body).contains(purl)
    })
}

/// How many times the view of the patch `uuid` was fetched: the download.
pub async fn view_gets(mock: &MockServer, uuid: &str) -> usize {
    requests(mock)
        .await
        .iter()
        .filter(|r| r.url.path().ends_with(&format!("/patches/view/{uuid}")))
        .count()
}
