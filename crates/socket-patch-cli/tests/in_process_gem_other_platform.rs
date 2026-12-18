//! A gem patch written for another platform's gem than the installed one.
//!
//! Every platform gem of a version has a patch of its own
//! (`pkg:gem/nokogiri@1.16.5?platform=x86_64-linux`), beside the patch of
//! the `ruby` platform gem. The gems of one version share their Ruby code
//! and their sources, so the first file of the `x86_64-linux` patch is on
//! disk, byte for byte, in an `arm64-darwin` copy, in a `java` copy and in
//! a copy built from the source gem. Its compiled files are not.
//!
//! Behaviors pinned, on a copy whose gemspec says which gem it is:
//!   * `scan` stores the `ruby` patch alone and applies it; the other
//!     platform's patch is not downloaded into the manifest.
//!   * `scan` with only another platform's patch on offer stores nothing
//!     and exits 0.
//!   * `scan --all-releases` stores both, and still applies the `ruby`
//!     patch alone: the other platform's record fails nothing.
//!   * a copy of the patch's own platform takes it, whichever way its
//!     platform is spelled (`x86_64-linux`, `x86_64-linux-gnu`).
//!   * two builds of the version in one gem home each take their own
//!     patch.
//!   * `rollback` undoes another platform's record that an earlier
//!     version wrote to the copy, beside a sibling build that is the
//!     record's own too.

use std::path::{Path, PathBuf};

use base64::Engine;
use serial_test::serial;
use socket_patch_cli::commands::rollback::{run as rollback_run, RollbackArgs};
use socket_patch_cli::commands::scan::{run as scan_run, ScanArgs};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "common/mod.rs"]
mod common;
use common::git_sha256;

const ORG: &str = "test-org";
const GEM_NAME: &str = "nokogiri";
const GEM_VERSION: &str = "1.16.5";

const UUID_RUBY: &str = "11111111-1111-4111-8111-aaaaaaaaaaaa";
const UUID_LINUX: &str = "22222222-2222-4222-8222-bbbbbbbbbbbb";

/// The platform the service's platform patch was written for.
const LINUX: &str = "x86_64-linux";

/// `lib/nokogiri.rb`, the same bytes in every gem of the version.
const RUBY_BEFORE: &[u8] = b"module Nokogiri\n  VERSION = '1.16.5'\nend\n";
const RUBY_AFTER: &[u8] = b"module Nokogiri\n  VERSION = '1.16.5'\nend\n# patched\n";

/// `lib/nokogiri/3.3/nokogiri.so` of the `x86_64-linux` gem: no other
/// gem of the version has the file.
const SO_PATH: &str = "lib/nokogiri/3.3/nokogiri.so";
const SO_BEFORE: &[u8] = b"\x7fELF x86_64 before";
const SO_AFTER: &[u8] = b"\x7fELF x86_64 after";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn base_purl() -> String {
    format!("pkg:gem/{GEM_NAME}@{GEM_VERSION}")
}

fn linux_purl() -> String {
    format!("{}?platform={LINUX}", base_purl())
}

fn gem_home(cwd: &Path) -> PathBuf {
    cwd.join("vendor/bundle/ruby/3.3.0")
}

/// Install the gem of `platform` (`None`: the `ruby` platform gem, as a
/// source build leaves it) with its gemspec, which is what says which gem
/// the copy is. The `x86_64-linux` gem also has its compiled file.
/// Returns the gem dir.
fn install_gem(cwd: &Path, platform: Option<&str>) -> PathBuf {
    let full_name = match platform {
        Some(platform) => format!("{GEM_NAME}-{GEM_VERSION}-{platform}"),
        None => format!("{GEM_NAME}-{GEM_VERSION}"),
    };
    let home = gem_home(cwd);
    let gem_dir = home.join("gems").join(&full_name);
    std::fs::create_dir_all(gem_dir.join("lib")).expect("create gem lib dir");
    std::fs::write(gem_dir.join("lib/nokogiri.rb"), RUBY_BEFORE).expect("write gem file");
    if platform.is_some_and(|platform| platform.starts_with(LINUX)) {
        let so = gem_dir.join(SO_PATH);
        std::fs::create_dir_all(so.parent().unwrap()).expect("create ext dir");
        std::fs::write(so, SO_BEFORE).expect("write compiled file");
    }
    let assigns_platform = platform
        .map(|platform| format!("  s.platform = \"{platform}\".freeze\n"))
        .unwrap_or_default();
    std::fs::create_dir_all(home.join("specifications")).expect("create specifications dir");
    std::fs::write(
        home.join("specifications")
            .join(format!("{full_name}.gemspec")),
        format!(
            "Gem::Specification.new do |s|\n  s.name = \"{GEM_NAME}\".freeze\n  \
             s.version = \"{GEM_VERSION}\".freeze\n{assigns_platform}end\n"
        ),
    )
    .expect("write gemspec");
    gem_dir
}

/// A service with the `x86_64-linux` patch of the gem (spelled
/// `linux_spelling` in its purl) and, with `ruby_patch`, the `ruby` one.
/// Both change `lib/nokogiri.rb` the same way; the platform patch also
/// replaces its compiled file.
async fn service(ruby_patch: bool, linux_spelling: &str) -> MockServer {
    let server = MockServer::start().await;
    let linux = format!("{}?platform={linux_spelling}", base_purl());
    let mut search = vec![serde_json::json!({
        "uuid": UUID_LINUX, "purl": linux, "tier": "free", "cveIds": [], "ghsaIds": [],
        "severity": "high", "title": "linux gem", "publishedAt": "2024-01-01T00:00:00Z",
        "description": "linux gem", "license": "MIT", "vulnerabilities": {},
    })];
    if ruby_patch {
        search.push(serde_json::json!({
            "uuid": UUID_RUBY, "purl": base_purl(), "tier": "free", "cveIds": [], "ghsaIds": [],
            "severity": "high", "title": "ruby gem", "publishedAt": "2024-01-01T00:00:00Z",
            "description": "ruby gem", "license": "MIT", "vulnerabilities": {},
        }));
    }
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{ "purl": base_purl(), "patches": search }],
            "canAccessPaidPatches": false,
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": search,
            "canAccessPaidPatches": false,
        })))
        .mount(&server)
        .await;

    let file = |before: &[u8], after: &[u8]| {
        serde_json::json!({
            "beforeHash": git_sha256(before),
            "afterHash": git_sha256(after),
            "blobContent": b64(after),
            "beforeBlobContent": b64(before),
        })
    };
    let view = |uuid: &str, purl: &str, files: serde_json::Value| {
        serde_json::json!({
            "uuid": uuid, "purl": purl, "publishedAt": "2024-01-01T00:00:00Z",
            "files": files, "vulnerabilities": {}, "description": "gem platform fixture",
            "license": "MIT", "tier": "free",
        })
    };
    let views = [
        (
            UUID_RUBY,
            view(
                UUID_RUBY,
                &base_purl(),
                serde_json::json!({ "lib/nokogiri.rb": file(RUBY_BEFORE, RUBY_AFTER) }),
            ),
        ),
        (
            UUID_LINUX,
            view(
                UUID_LINUX,
                &linux,
                serde_json::json!({
                    "lib/nokogiri.rb": file(RUBY_BEFORE, RUBY_AFTER),
                    SO_PATH: file(SO_BEFORE, SO_AFTER),
                }),
            ),
        ),
    ];
    for (uuid, body) in views {
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    server
}

fn scan_args(cwd: &Path, api_url: String, all_releases: bool) -> ScanArgs {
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
            api_url: Some(api_url),
            api_token: Some("fake".to_string()),
            ecosystems: Some(vec!["gem".to_string()]),
            dry_run: false,
            ..socket_patch_cli::args::GlobalArgs::default()
        },
        batch_size: Some(100),
        prune: false,
        sync: false,
        mode: Some(socket_patch_cli::commands::scan::ScanMode::Agent),
        all_releases,
        vex: Default::default(),
        rollout: Default::default(),
    }
}

/// The manifest's record keys, sorted; empty when no manifest was written.
fn manifest_keys(cwd: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(cwd.join(".socket/manifest.json")) else {
        return Vec::new();
    };
    let manifest: serde_json::Value = serde_json::from_str(&raw).expect("manifest json");
    let mut keys: Vec<String> = manifest["patches"]
        .as_object()
        .map(|patches| patches.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

/// The copies that are not the `x86_64-linux` gem: another platform's
/// precompiled gem, the JRuby gem, and a build of the source gem.
const OTHER_COPIES: [Option<&str>; 3] = [Some("arm64-darwin"), Some("java"), None];

#[tokio::test]
#[serial]
async fn scan_takes_the_ruby_patch_beside_another_platforms() {
    for platform in OTHER_COPIES {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gem_dir = install_gem(tmp.path(), platform);
        let server = service(true, LINUX).await;

        let code = scan_run(scan_args(tmp.path(), server.uri(), false)).await;
        assert_eq!(
            code, 0,
            "{platform:?}: the ruby patch applies, nothing fails"
        );
        assert_eq!(
            manifest_keys(tmp.path()),
            [base_purl()],
            "{platform:?}: only the ruby patch is the copy's"
        );
        assert_eq!(
            std::fs::read(gem_dir.join("lib/nokogiri.rb")).unwrap(),
            RUBY_AFTER,
            "{platform:?}: the copy is patched"
        );
        assert!(
            !gem_dir.join(SO_PATH).exists(),
            "{platform:?}: no file of the linux gem is written"
        );
    }
}

#[tokio::test]
#[serial]
async fn scan_leaves_out_a_lone_patch_of_another_platform() {
    for platform in OTHER_COPIES {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gem_dir = install_gem(tmp.path(), platform);
        let server = service(false, LINUX).await;

        let code = scan_run(scan_args(tmp.path(), server.uri(), false)).await;
        assert_eq!(code, 0, "{platform:?}: nothing to apply is no failure");
        assert_eq!(
            manifest_keys(tmp.path()),
            Vec::<String>::new(),
            "{platform:?}: the linux patch is not recorded"
        );
        assert_eq!(
            std::fs::read(gem_dir.join("lib/nokogiri.rb")).unwrap(),
            RUBY_BEFORE,
            "{platform:?}: the copy is untouched"
        );
        assert!(!gem_dir.join(SO_PATH).exists());

        // A second run finds the same and fails nothing either.
        let code = scan_run(scan_args(tmp.path(), server.uri(), false)).await;
        assert_eq!(code, 0, "{platform:?}: second scan");
    }
}

#[tokio::test]
#[serial]
async fn broad_scan_applies_the_ruby_patch_alone() {
    for platform in OTHER_COPIES {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gem_dir = install_gem(tmp.path(), platform);
        let server = service(true, LINUX).await;

        let code = scan_run(scan_args(tmp.path(), server.uri(), true)).await;
        assert_eq!(
            code, 0,
            "{platform:?}: the linux record is not the copy's, so it fails nothing"
        );
        assert_eq!(
            manifest_keys(tmp.path()),
            [base_purl(), linux_purl()],
            "{platform:?}: --all-releases records every patch"
        );
        assert_eq!(
            std::fs::read(gem_dir.join("lib/nokogiri.rb")).unwrap(),
            RUBY_AFTER,
            "{platform:?}: the copy is patched"
        );
        assert!(
            !gem_dir.join(SO_PATH).exists(),
            "{platform:?}: no file of the linux gem is written"
        );
    }
}

#[tokio::test]
#[serial]
async fn own_platform_copy_takes_its_patch_in_either_spelling() {
    for (copy, record) in [
        ("x86_64-linux", "x86_64-linux"),
        ("x86_64-linux", "x86_64-linux-gnu"),
        ("x86_64-linux-gnu", "x86_64-linux"),
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let gem_dir = install_gem(tmp.path(), Some(copy));
        let server = service(true, record).await;

        let code = scan_run(scan_args(tmp.path(), server.uri(), false)).await;
        assert_eq!(code, 0, "{copy} copy, {record} patch");
        assert_eq!(
            manifest_keys(tmp.path()),
            [format!("{}?platform={record}", base_purl())],
            "{copy} copy takes the {record} patch alone"
        );
        assert_eq!(
            std::fs::read(gem_dir.join("lib/nokogiri.rb")).unwrap(),
            RUBY_AFTER
        );
        assert_eq!(std::fs::read(gem_dir.join(SO_PATH)).unwrap(), SO_AFTER);
    }
}

/// glibc and musl Linux are two platforms: the glibc patch's compiled
/// files are not the musl gem's.
#[tokio::test]
#[serial]
async fn musl_copy_does_not_take_the_glibc_patch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let gem_dir = install_gem(tmp.path(), Some("x86_64-linux-musl"));
    let server = service(true, "x86_64-linux-gnu").await;

    let code = scan_run(scan_args(tmp.path(), server.uri(), false)).await;
    assert_eq!(code, 0);
    assert_eq!(manifest_keys(tmp.path()), [base_purl()]);
    assert_eq!(
        std::fs::read(gem_dir.join("lib/nokogiri.rb")).unwrap(),
        RUBY_AFTER
    );
    assert_eq!(
        std::fs::read(gem_dir.join(SO_PATH)).unwrap(),
        SO_BEFORE,
        "the musl gem's compiled file is left as it is"
    );
}

/// One gem home can hold the source build beside a platform gem of the
/// same version. Each takes the patch written for it, so both patches
/// are recorded.
#[tokio::test]
#[serial]
async fn two_builds_in_one_home_each_take_their_own_patch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ruby_dir = install_gem(tmp.path(), None);
    let linux_dir = install_gem(tmp.path(), Some(LINUX));
    let server = service(true, LINUX).await;

    let code = scan_run(scan_args(tmp.path(), server.uri(), false)).await;
    assert_eq!(code, 0);
    assert_eq!(manifest_keys(tmp.path()), [base_purl(), linux_purl()]);
    for dir in [&ruby_dir, &linux_dir] {
        assert_eq!(
            std::fs::read(dir.join("lib/nokogiri.rb")).unwrap(),
            RUBY_AFTER,
            "{}",
            dir.display()
        );
    }
    assert_eq!(std::fs::read(linux_dir.join(SO_PATH)).unwrap(), SO_AFTER);
    assert!(!ruby_dir.join(SO_PATH).exists());
}

fn rollback_args(cwd: &Path, api_url: String) -> RollbackArgs {
    RollbackArgs {
        targets: Vec::new(),
        preserve_state: false,
        common: socket_patch_cli::args::GlobalArgs {
            cwd: cwd.to_path_buf(),
            org: Some(ORG.to_string()),
            api_url: Some(api_url),
            api_token: Some("fake".to_string()),
            json: true,
            ecosystems: Some(vec!["gem".to_string()]),
            ..socket_patch_cli::args::GlobalArgs::default()
        },
    }
}

/// An earlier version matched the glibc record to a musl copy by the file
/// the gems share, and under `--force` wrote its compiled file there.
/// `rollback` still undoes that record with the copy's own: the file is
/// not left behind with no record to restore it.
#[tokio::test]
#[serial]
async fn rollback_undoes_another_platforms_record_an_earlier_version_wrote() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let gem_dir = install_gem(tmp.path(), Some("x86_64-linux-musl"));
    let server = service(true, "x86_64-linux-gnu").await;

    // Both records in the manifest, the ruby one applied.
    let code = scan_run(scan_args(tmp.path(), server.uri(), true)).await;
    assert_eq!(code, 0);
    assert_eq!(std::fs::read(gem_dir.join(SO_PATH)).unwrap(), SO_BEFORE);
    // What the earlier version's forced apply of the glibc record left.
    std::fs::write(gem_dir.join(SO_PATH), SO_AFTER).unwrap();

    let code = rollback_run(rollback_args(tmp.path(), server.uri())).await;
    assert_eq!(code, 0);
    assert_eq!(
        std::fs::read(gem_dir.join("lib/nokogiri.rb")).unwrap(),
        RUBY_BEFORE
    );
    assert_eq!(
        std::fs::read(gem_dir.join(SO_PATH)).unwrap(),
        SO_BEFORE,
        "the glibc record's file is restored too"
    );
}

/// The other platform's record that wrote nothing to the copy is not
/// rolled back there: its compiled file is the copy's own, untouched.
#[tokio::test]
#[serial]
async fn rollback_leaves_another_platforms_unwritten_record_alone() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let gem_dir = install_gem(tmp.path(), Some("arm64-darwin"));
    let server = service(true, LINUX).await;

    let code = scan_run(scan_args(tmp.path(), server.uri(), true)).await;
    assert_eq!(code, 0);
    assert_eq!(manifest_keys(tmp.path()), [base_purl(), linux_purl()]);

    let code = rollback_run(rollback_args(tmp.path(), server.uri())).await;
    assert_eq!(code, 0, "the linux record fails nothing");
    assert_eq!(
        std::fs::read(gem_dir.join("lib/nokogiri.rb")).unwrap(),
        RUBY_BEFORE
    );
    assert!(!gem_dir.join(SO_PATH).exists());
}

/// Two builds in one gem home under the glibc record alone: the glibc
/// copy is that record's, and an earlier version also took it for the
/// musl copy's and wrote it there. `rollback` undoes it on both copies:
/// the musl copy matches no record of its own, and its sibling's rollback
/// drops the record from the manifest, so nothing would be left to
/// restore it later.
#[tokio::test]
#[serial]
async fn rollback_undoes_another_platforms_record_beside_its_own_build() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let linux_dir = install_gem(tmp.path(), Some(LINUX));
    let musl_dir = install_gem(tmp.path(), Some("x86_64-linux-musl"));
    let server = service(false, LINUX).await;

    scan_run(scan_args(tmp.path(), server.uri(), false)).await;
    assert_eq!(manifest_keys(tmp.path()), [linux_purl()]);
    assert_eq!(std::fs::read(linux_dir.join(SO_PATH)).unwrap(), SO_AFTER);
    assert_eq!(std::fs::read(musl_dir.join(SO_PATH)).unwrap(), SO_BEFORE);
    // What the earlier version's forced apply of the glibc record left.
    std::fs::write(musl_dir.join("lib/nokogiri.rb"), RUBY_AFTER).unwrap();
    std::fs::write(musl_dir.join(SO_PATH), SO_AFTER).unwrap();

    let code = rollback_run(rollback_args(tmp.path(), server.uri())).await;
    assert_eq!(code, 0);
    for dir in [&linux_dir, &musl_dir] {
        assert_eq!(
            std::fs::read(dir.join("lib/nokogiri.rb")).unwrap(),
            RUBY_BEFORE,
            "{}",
            dir.display()
        );
        assert_eq!(
            std::fs::read(dir.join(SO_PATH)).unwrap(),
            SO_BEFORE,
            "{}",
            dir.display()
        );
    }
}
