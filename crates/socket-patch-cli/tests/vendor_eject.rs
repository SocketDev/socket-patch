//! v5 WS2 eject: standalone `vendor` in a HOSTED project.
//!
//! A hosted project keeps no manifest and no ledger — its patch set is the
//! hosted pins in its lockfiles. A plain `vendor` there EJECTS: each pin's
//! record is fetched from the API (`patches/view/<uuid>`), vendored into
//! `.socket/vendor/`, and the lock is rewired hosted → vendored (restoring
//! the pin's upstream registry entry first, so `vendor --revert` later lands
//! on the upstream registry entry, not the hosted URL).
//!
//! Every run goes through the built binary with a scrubbed environment: the
//! API, the npm registry (`SOCKET_NPM_REGISTRY`) and the patch-server origin
//! (`SOCKET_PATCH_SERVER_URL`, what makes the mock hosted URL count as
//! hosted) all point at a wiremock, including the prebuilt artifact service.

#[path = "common/envelope.rs"]
mod envelope;
#[path = "common/hermetic.rs"]
mod hermetic;
#[path = "prebuilt_common/mod.rs"]
mod prebuilt_common;
use envelope::find_event;

use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde_json::{json, Value};
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: &str = "test-org";
const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
const GRANT: &str = "55555555-5555-4555-8555-555555555555";
const PURL: &str = "pkg:npm/left-pad@1.3.0";
const ORIG_INDEX: &[u8] = b"module.exports = () => 'orig';\n";
const PATCHED_INDEX: &[u8] = b"module.exports = () => 'patched';\n";
const HOSTED_INTEGRITY: &str = "sha512-HOSTEDpatchedHOSTEDpatched==";
const UPSTREAM_INTEGRITY: &str = "sha512-UPSTREAMupstreamUPSTREAM==";

struct Project {
    tmp: tempfile::TempDir,
    server: MockServer,
}

impl Project {
    fn root(&self) -> &Path {
        self.tmp.path()
    }
    fn lock_path(&self) -> PathBuf {
        self.root().join("package-lock.json")
    }
    fn lock(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.lock_path()).unwrap()).unwrap()
    }
    fn lock_bytes(&self) -> Vec<u8> {
        std::fs::read(self.lock_path()).unwrap()
    }
    fn hosted_url(&self) -> String {
        format!(
            "{}/patch/npm/left-pad/1.3.0/{GRANT}/{UUID}/left-pad-1.3.0.tgz",
            self.server.uri()
        )
    }
    fn upstream_tarball(&self) -> String {
        format!("{}/left-pad/-/left-pad-1.3.0.tgz", self.server.uri())
    }
    fn artifact(&self) -> PathBuf {
        self.root()
            .join(format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"))
    }
    fn redirect_state(&self) -> PathBuf {
        self.root().join(".socket/vendor/redirect-state.json")
    }

    /// Run the binary against the mocks in the hermetic `SOCKET_*`
    /// environment.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        self.run_with_env(args, &[])
    }

    /// [`Self::run`] with extra environment variables (a failpoint).
    fn run_with_env(&self, args: &[&str], extra: &[(&str, &str)]) -> (i32, String, String) {
        let mut cmd = hermetic::binary_command();
        cmd.args(args)
            .arg("--cwd")
            .arg(self.root())
            .current_dir(self.root());
        let uri = self.server.uri();
        cmd.env("SOCKET_API_URL", &uri)
            .env("SOCKET_API_TOKEN", "fake-token")
            .env("SOCKET_ORG_SLUG", ORG)
            .env("SOCKET_NPM_REGISTRY", &uri)
            .env("SOCKET_PATCH_SERVER_URL", &uri)
            .env("SOCKET_VENDOR_SOURCE", "service");
        for (key, value) in extra {
            cmd.env(key, value);
        }
        let out = cmd.output().expect("spawn socket-patch");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn run_json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let (code, stdout, stderr) = self.run(&all);
        let env = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("--json must emit an envelope: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
        });
        (code, env)
    }
}

/// A hosted npm project: package-lock.json pins left-pad to the mock hosted
/// tarball (what `scan --mode hosted` leaves behind), the installed copy
/// carries the pristine file, and there is NO `.socket/` at all.
async fn hosted_project(hosted: bool) -> Project {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let project = Project { tmp, server };
    let root = project.root();
    std::fs::write(
        root.join("package.json"),
        br#"{"name":"fixture","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}"#,
    )
    .unwrap();
    let pkg = root.join("node_modules/left-pad");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        br#"{"name":"left-pad","version":"1.3.0"}"#,
    )
    .unwrap();
    std::fs::write(pkg.join("index.js"), ORIG_INDEX).unwrap();
    let (resolved, integrity) = if hosted {
        (project.hosted_url(), HOSTED_INTEGRITY.to_string())
    } else {
        (project.upstream_tarball(), UPSTREAM_INTEGRITY.to_string())
    };
    let lock = json!({
        "name": "fixture",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": true,
        "packages": {
            "": { "name": "fixture", "version": "1.0.0", "dependencies": { "left-pad": "1.3.0" } },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": resolved,
                "integrity": integrity,
                "license": "WTFPL"
            }
        }
    });
    let mut bytes = serde_json::to_vec_pretty(&lock).unwrap();
    bytes.push(b'\n');
    std::fs::write(root.join("package-lock.json"), bytes).unwrap();
    project
}

/// The npm registry's version document for the upstream restore.
async fn mock_registry(p: &Project) {
    Mock::given(method("GET"))
        .and(path("/left-pad/1.3.0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "left-pad",
            "version": "1.3.0",
            "dist": {
                "tarball": p.upstream_tarball(),
                "integrity": UPSTREAM_INTEGRITY,
                "shasum": "0000000000000000000000000000000000000000"
            }
        })))
        .mount(&p.server)
        .await;
}

/// `GET patches/view/<uuid>`: the record, with the patched blob inline.
async fn mock_view(p: &Project) {
    let before = compute_git_sha256_from_bytes(ORIG_INDEX);
    let after = compute_git_sha256_from_bytes(PATCHED_INDEX);
    let archive_view = json!({
        "uuid": UUID,
        "purl": PURL,
        "publishedAt": "2026-01-01T00:00:00Z",
        "files": {
            "package/index.js": {
                "beforeHash": before,
                "afterHash": after,
                "blobContent": base64::engine::general_purpose::STANDARD.encode(PATCHED_INDEX)
            }
        },
        "vulnerabilities": {},
        "description": "eject fixture",
        "license": "MIT",
        "tier": "free"
    });
    prebuilt_common::mount_view(&p.server, &archive_view, None).await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(archive_view))
        .mount(&p.server)
        .await;
}

/// (1) + (2): eject vendors the hosted pin into `.socket/vendor/`, rewires
/// the lock to the vendored artifact, writes no hosted ledger and no
/// manifest; `vendor --revert` then returns the lock to the UPSTREAM
/// registry entry (registry tarball + upstream integrity), not the hosted
/// URL.
#[tokio::test]
async fn eject_vendors_hosted_pins_and_revert_returns_to_upstream() {
    let p = hosted_project(true).await;
    mock_registry(&p).await;
    mock_view(&p).await;

    let (code, env) = p.run_json(&["vendor"]);
    assert_eq!(code, 0, "eject must succeed: {env:#}");
    let applied = find_event(&env, "applied", None);
    assert_eq!(applied["purl"], PURL, "{env:#}");
    // The eject restores upstream as its own planned step before vendoring,
    // so the per-purl takeover warning never fires.
    assert!(
        !env.to_string()
            .contains("vendor_takeover_reverted_redirect"),
        "{env:#}"
    );
    assert!(
        p.artifact().is_file(),
        "the artifact lands in .socket/vendor/"
    );
    let lock = p.lock();
    let entry = &lock["packages"]["node_modules/left-pad"];
    let resolved = entry["resolved"].as_str().unwrap_or_default();
    assert!(
        resolved.contains(&format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz")),
        "the lock is wired to the vendored artifact: {lock:#}"
    );
    assert!(
        !String::from_utf8_lossy(&p.lock_bytes()).contains(&p.hosted_url()),
        "no hosted residue: {lock:#}"
    );
    assert!(!p.redirect_state().exists(), "no hosted ledger is written");
    assert!(
        !p.root().join(".socket/manifest.json").exists(),
        "an eject is manifest-free"
    );
    let state: Value =
        serde_json::from_slice(&std::fs::read(p.root().join(".socket/vendor/state.json")).unwrap())
            .unwrap();
    assert!(
        state["entries"].get(PURL).is_some(),
        "the vendor ledger tracks the ejected purl: {state:#}"
    );

    // A re-run is a no-op: nothing is hosted any more, so there is nothing
    // to eject (the no-manifest path), and the lock stays vendored.
    let vendored = p.lock_bytes();
    let (code, env) = p.run_json(&["vendor"]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(env["status"], "noManifest", "{env:#}");
    assert_eq!(p.lock_bytes(), vendored);

    let (code, env) = p.run_json(&["vendor", "--revert"]);
    assert_eq!(code, 0, "revert must succeed: {env:#}");
    let lock = p.lock();
    let entry = &lock["packages"]["node_modules/left-pad"];
    assert_eq!(
        entry["resolved"],
        p.upstream_tarball(),
        "revert lands on the upstream registry tarball: {lock:#}"
    );
    assert_eq!(entry["integrity"], UPSTREAM_INTEGRITY, "{lock:#}");
    assert!(!p.artifact().exists(), "the artifact is removed");
    assert!(!p.redirect_state().exists());
}

/// One of hosted mode's Maven repository filter files that cannot be read
/// is no reason to refuse an eject, of an npm pin or of any other: a scan
/// and a rollback leave such a file where it is, and so does the eject.
/// (Root reads any file, so there is nothing to see as root.)
#[cfg(unix)]
#[tokio::test]
async fn eject_is_not_refused_over_a_maven_filter_file_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt as _;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let p = hosted_project(true).await;
    mock_registry(&p).await;
    mock_view(&p).await;
    let filter = p
        .root()
        .join(".mvn/socket-patch/prefixes-socket-patch-77777777-7777-4777-8777-777777777777.txt");
    std::fs::create_dir_all(filter.parent().unwrap()).unwrap();
    std::fs::write(&filter, "## repository-prefixes/2.0\n").unwrap();
    let mode = |mode: u32| {
        std::fs::set_permissions(&filter, std::fs::Permissions::from_mode(mode)).unwrap()
    };

    mode(0o000);
    let (code, env) = p.run_json(&["vendor"]);
    mode(0o644);
    assert_eq!(code, 0, "the eject is not refused: {env:#}");
    assert_eq!(find_event(&env, "applied", None)["purl"], PURL, "{env:#}");
    assert!(p.artifact().is_file(), "the npm pin is vendored");
    assert_eq!(
        std::fs::read_to_string(&filter).unwrap(),
        "## repository-prefixes/2.0\n",
        "the file is left as it is"
    );
}

/// #1782: an eject that dies before its group commit (a SIGKILL, a Ctrl-C,
/// a CI cancel) leaves the project hosted, exactly as found: the upstream
/// restore is captured with the vendored wiring and lands only with the
/// commit's journal. A re-run then sees the hosted pin and completes the
/// eject, instead of answering `noManifest` over an unpatched lock.
#[tokio::test]
async fn eject_killed_before_its_commit_stays_hosted_and_reruns() {
    let p = hosted_project(true).await;
    mock_registry(&p).await;
    mock_view(&p).await;
    let before = p.lock_bytes();

    let (code, stdout, stderr) = p.run_with_env(
        &["vendor", "--json"],
        &[("SOCKET_PATCH_FAILPOINT", "vendor_group_commit")],
    );
    assert_eq!(
        code, 86,
        "the failpoint kills the eject\n{stdout}\n{stderr}"
    );
    assert_eq!(
        p.lock_bytes(),
        before,
        "nothing reached the lock before the commit: it still pins the hosted tarball"
    );
    assert!(!p
        .root()
        .join(socket_patch_core::utils::group_commit::COMMIT_JOURNAL_REL)
        .exists());
    assert!(!p.root().join(".socket/vendor/state.json").exists());

    let (code, env) = p.run_json(&["vendor"]);
    assert_eq!(code, 0, "the re-run ejects: {env:#}");
    assert_eq!(find_event(&env, "applied", None)["purl"], PURL, "{env:#}");
    let lock = p.lock();
    let resolved = lock["packages"]["node_modules/left-pad"]["resolved"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        resolved.contains(&format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz")),
        "{lock:#}"
    );
}

/// #1782, the other half: an eject killed once its commit journal is
/// durable is finished by the next command that takes the apply lock, so
/// the restore and the vendored wiring land together (never a lock back
/// on the registry with no vendored entry).
#[tokio::test]
async fn eject_killed_after_its_journal_rolls_forward() {
    let p = hosted_project(true).await;
    mock_registry(&p).await;
    mock_view(&p).await;

    let (code, stdout, stderr) = p.run_with_env(
        &["vendor", "--json"],
        &[("SOCKET_PATCH_FAILPOINT", "group_commit_journal")],
    );
    assert_eq!(
        code, 86,
        "the failpoint kills the eject\n{stdout}\n{stderr}"
    );
    assert!(p
        .root()
        .join(socket_patch_core::utils::group_commit::COMMIT_JOURNAL_REL)
        .exists());

    let (code, env) = p.run_json(&["vendor"]);
    assert_eq!(code, 0, "{env:#}");
    assert!(!p
        .root()
        .join(socket_patch_core::utils::group_commit::COMMIT_JOURNAL_REL)
        .exists());
    let lock = p.lock();
    let resolved = lock["packages"]["node_modules/left-pad"]["resolved"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        resolved.contains(&format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz")),
        "the replay wired the vendored artifact: {lock:#}"
    );
    let state: Value =
        serde_json::from_slice(&std::fs::read(p.root().join(".socket/vendor/state.json")).unwrap())
            .unwrap();
    assert!(state["entries"].get(PURL).is_some(), "{state:#}");
}

/// Hosted pins remain the input when an agent manifest is present. The
/// manifest does not list this patch and nothing is installed locally.
#[tokio::test]
async fn eject_reads_hosted_lockfiles_even_with_a_manifest() {
    let p = hosted_project(true).await;
    std::fs::remove_dir_all(p.root().join("node_modules")).unwrap();
    std::fs::create_dir(p.root().join(".socket")).unwrap();
    let manifest_path = p.root().join(".socket/manifest.json");
    let manifest = b"{\"patches\": {}}\n";
    std::fs::write(&manifest_path, manifest).unwrap();
    mock_registry(&p).await;
    mock_view(&p).await;

    let original_lock = p.lock_bytes();
    let (code, preview) = p.run_json(&["vendor", "--dry-run"]);
    assert_eq!(code, 0, "{preview:#}");
    assert_eq!(
        find_event(&preview, "applied", Some("eject_planned"))["purl"],
        PURL
    );
    assert_eq!(p.lock_bytes(), original_lock);
    assert!(!p.artifact().exists());

    let (code, env) = p.run_json(&["vendor"]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(find_event(&env, "applied", None)["purl"], PURL);
    assert!(p.artifact().is_file());
    assert!(p.lock()["packages"]["node_modules/left-pad"]["resolved"]
        .as_str()
        .unwrap()
        .contains(".socket/vendor/"));
    assert_eq!(std::fs::read(&manifest_path).unwrap(), manifest);
    assert!(!p.root().join("node_modules").exists());
    let state: Value =
        serde_json::from_slice(&std::fs::read(p.root().join(".socket/vendor/state.json")).unwrap())
            .unwrap();
    assert_eq!(state["entries"][PURL]["detached"], true);
}

/// The hosted-to-vendored transition also needs explicit patch consent.
#[tokio::test]
async fn eject_requires_user_patch_consent_and_reports_it_in_previews_and_writes() {
    let p = hosted_project(true).await;
    let patch = p.root().join("patches/left-pad+1.3.0.patch");
    std::fs::create_dir_all(patch.parent().unwrap()).unwrap();
    std::fs::write(&patch, b"user diff\n").unwrap();
    let before = p.lock_bytes();

    let (code, env) = p.run_json(&["vendor", "--yes"]);
    assert_eq!(code, 1, "{env:#}");
    assert_eq!(env["error"]["code"], "user_patch_conflict");
    assert_eq!(p.lock_bytes(), before);
    assert!(p.server.received_requests().await.unwrap().is_empty());

    mock_registry(&p).await;
    mock_view(&p).await;
    for args in [
        vec!["vendor", "--allow-patch-conflicts", "--dry-run"],
        vec!["vendor", "--allow-patch-conflicts"],
    ] {
        let (code, env) = p.run_json(&args);
        assert_eq!(code, 0, "{args:?}: {env:#}");
        assert!(
            env["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w["code"] == "user_patch_override"),
            "{env:#}"
        );
        assert_eq!(std::fs::read(&patch).unwrap(), b"user diff\n");
        if args.contains(&"--dry-run") {
            assert_eq!(p.lock_bytes(), before);
            assert!(!p.artifact().exists());
        } else {
            assert!(p.artifact().exists());
        }
    }
}

/// Human eject: the first line announces the eject.
#[tokio::test]
async fn eject_human_output_announces_the_eject() {
    let p = hosted_project(true).await;
    mock_registry(&p).await;
    mock_view(&p).await;

    let (code, stdout, stderr) = p.run(&["vendor", "--dry-run"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout
            .lines()
            .next()
            .is_some_and(|l| l.starts_with("Would eject 1 hosted package into .socket/vendor/")),
        "dry-run first line: {stdout}"
    );
    assert!(!p.artifact().exists(), "a dry run vendors nothing");

    let (code, stdout, stderr) = p.run(&["vendor"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout
            .lines()
            .next()
            .is_some_and(|l| l.starts_with("Ejecting 1 hosted package into .socket/vendor/")),
        "first line: {stdout}"
    );
    assert!(p.artifact().is_file());
}

/// (3): a failed view fetch is a `patch_fetch_failed` failure and exit 1;
/// the hosted pin is left exactly as found.
#[tokio::test]
async fn eject_view_fetch_failure_is_patch_fetch_failed() {
    let p = hosted_project(true).await;
    mock_registry(&p).await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(500))
        .mount(&p.server)
        .await;
    let before = p.lock_bytes();

    let (code, env) = p.run_json(&["vendor"]);
    assert_eq!(code, 1, "{env:#}");
    let failed = find_event(&env, "failed", Some("patch_fetch_failed"));
    assert_eq!(failed["purl"], PURL, "{env:#}");
    assert_eq!(p.lock_bytes(), before, "the hosted pin stays as found");
    assert!(!p.artifact().exists(), "nothing is vendored");
    assert!(!p.redirect_state().exists());
}

/// (4): no manifest and no hosted pins — the old calm no-op: exit 0,
/// `noManifest`, nothing written, no API call.
#[tokio::test]
async fn no_manifest_and_no_hosted_pins_is_a_noop() {
    let p = hosted_project(false).await;
    let before = p.lock_bytes();

    let (code, env) = p.run_json(&["vendor"]);
    assert_eq!(code, 0, "{env:#}");
    assert_eq!(env["status"], "noManifest", "{env:#}");
    assert_eq!(p.lock_bytes(), before);
    assert!(!p.root().join(".socket").exists(), "nothing is created");
    assert!(
        p.server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "the no-op never talks to the API or the registry"
    );

    let (code, stdout, stderr) = p.run(&["vendor"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("No manifest found, nothing to vendor."),
        "{stdout}"
    );
}

// ── The eject, then a newer patch (#2822, #2828) ──────────────────────

const SCOPED: &str = "@socktest/scoped-pkg";
/// [`SCOPED`] 1.0.0 as the patch service names it, percent-encoded.
const SCOPED_SERVED: &str = "pkg:npm/%40socktest/scoped-pkg@1.0.0";
/// [`SCOPED`] 1.0.0 as lockfile discovery names it.
const SCOPED_LOCKED: &str = "pkg:npm/@socktest/scoped-pkg@1.0.0";
const UUID_NEWER: &str = "bbbbbbbb-2222-4222-8222-222222222222";
const PATCHED_NEWER: &[u8] = b"module.exports = () => 'patched again';\n";

/// [`hosted_project`] for [`SCOPED`], with the registry's version document.
async fn hosted_scoped_project() -> Project {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let project = Project { tmp, server };
    let root = project.root();
    std::fs::write(
        root.join("package.json"),
        format!(
            r#"{{"name":"fixture","version":"1.0.0","private":true,"dependencies":{{"{SCOPED}":"1.0.0"}}}}"#
        ),
    )
    .unwrap();
    let pkg = root.join("node_modules").join(SCOPED);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        format!(r#"{{"name":"{SCOPED}","version":"1.0.0"}}"#),
    )
    .unwrap();
    std::fs::write(pkg.join("index.js"), ORIG_INDEX).unwrap();
    let uri = project.server.uri();
    let lock = json!({
        "name": "fixture",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": true,
        "packages": {
            "": { "name": "fixture", "version": "1.0.0", "dependencies": { SCOPED: "1.0.0" } },
            format!("node_modules/{SCOPED}"): {
                "version": "1.0.0",
                "resolved": format!(
                    "{uri}/patch/npm/%40socktest/scoped-pkg/1.0.0/{GRANT}/{UUID}/scoped-pkg-1.0.0.tgz"
                ),
                "integrity": HOSTED_INTEGRITY,
                "license": "MIT"
            }
        }
    });
    let mut bytes = serde_json::to_vec_pretty(&lock).unwrap();
    bytes.push(b'\n');
    std::fs::write(root.join("package-lock.json"), bytes).unwrap();
    Mock::given(method("GET"))
        .and(path_regex("^/@socktest(%2[fF]|/)scoped-pkg/1.0.0$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": SCOPED,
            "version": "1.0.0",
            "dist": {
                "tarball": scoped_upstream_tarball(&project),
                "integrity": UPSTREAM_INTEGRITY,
                "shasum": "0000000000000000000000000000000000000000"
            }
        })))
        .mount(&project.server)
        .await;
    project
}

fn scoped_upstream_tarball(p: &Project) -> String {
    format!("{}/{SCOPED}/-/scoped-pkg-1.0.0.tgz", p.server.uri())
}

/// Patch `uuid` of [`SCOPED`] on the service, every record of it under
/// [`SCOPED_SERVED`]: the record, its prebuilt artifact and discovery,
/// which answers the purl the crawler asked about. Of two patches,
/// discovery answers the one with the lower `priority`.
async fn mount_scoped_patch(p: &Project, uuid: &str, patched: &[u8], priority: u8) {
    let view = json!({
        "uuid": uuid,
        "purl": SCOPED_SERVED,
        "publishedAt": "2026-01-01T00:00:00Z",
        "files": {
            "package/index.js": {
                "beforeHash": compute_git_sha256_from_bytes(ORIG_INDEX),
                "afterHash": compute_git_sha256_from_bytes(patched),
                "blobContent": base64::engine::general_purpose::STANDARD.encode(patched)
            }
        },
        "vulnerabilities": {},
        "description": "eject fixture",
        "license": "MIT",
        "tier": "free"
    });
    prebuilt_common::mount_view(&p.server, &view, None).await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view))
        .mount(&p.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "packages": [{ "purl": SCOPED_LOCKED, "patches": [{
                "uuid": uuid, "purl": SCOPED_SERVED, "tier": "free", "cveIds": [],
                "ghsaIds": [], "severity": "high", "title": "eject fixture"
            }]}],
            "canAccessPaidPatches": false,
        })))
        .with_priority(priority)
        .mount(&p.server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "patches": [{
                "uuid": uuid, "purl": SCOPED_SERVED, "publishedAt": "2026-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .with_priority(priority)
        .mount(&p.server)
        .await;
}

/// `(key, patch uuid)` of every vendor ledger entry, sorted.
fn vendor_ledger(p: &Project) -> Vec<(String, String)> {
    let Ok(bytes) = std::fs::read(p.root().join(".socket/vendor/state.json")) else {
        return Vec::new();
    };
    let state: Value = serde_json::from_slice(&bytes).unwrap();
    let mut entries: Vec<(String, String)> = state["entries"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, entry)| (key.clone(), entry["uuid"].as_str().unwrap().to_string()))
        .collect();
    entries.sort();
    entries
}

/// #2828: the eject filed a scoped package under the purl as the lock
/// spells it (`pkg:npm/@scope/…`), and the next patch update filed it
/// again under the purl the patch record names (`pkg:npm/%40scope/…`),
/// beside the first entry. `vendor --check` then failed over the entry
/// nothing wires, and `rollback` refused both entries and restored
/// nothing. The update replaces the eject's entry, whether this release
/// filed it or an earlier one did, and `rollback` restores the registry
/// entry.
#[tokio::test]
async fn a_newer_patch_after_the_eject_replaces_the_entry_of_a_scoped_package() {
    for earlier in [true, false] {
        let tag = if earlier {
            "ejected by an earlier release"
        } else {
            "ejected now"
        };
        let p = hosted_scoped_project().await;
        mount_scoped_patch(&p, UUID, PATCHED_INDEX, 5).await;
        let (code, env) = p.run_json(&["vendor", "--yes"]);
        assert_eq!(code, 0, "{tag}: the eject: {env:#}");
        if earlier {
            // The ledger as the eject wrote it before it filed a record
            // under the purl its patch names: under the lock's.
            let path = p.root().join(".socket/vendor/state.json");
            let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let entries = state["entries"].as_object_mut().unwrap();
            if let Some(mut entry) = entries.remove(SCOPED_SERVED) {
                entry["basePurl"] = json!(SCOPED_LOCKED);
                entries.insert(SCOPED_LOCKED.to_string(), entry);
            }
            std::fs::write(&path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
        }
        let filed = if earlier {
            SCOPED_LOCKED
        } else {
            SCOPED_SERVED
        };
        assert_eq!(
            vendor_ledger(&p),
            [(filed.to_string(), UUID.to_string())],
            "{tag}: the eject's entry"
        );

        mount_scoped_patch(&p, UUID_NEWER, PATCHED_NEWER, 1).await;
        let (code, env) = p.run_json(&["scan", "--mode", "vendored", "--yes"]);
        assert_eq!(
            code, 0,
            "{tag}: scan --mode vendored at the newer patch: {env:#}"
        );
        assert_eq!(
            vendor_ledger(&p),
            [(SCOPED_SERVED.to_string(), UUID_NEWER.to_string())],
            "{tag}: the newer patch's entry replaces the eject's"
        );
        let entry = &p.lock()["packages"][format!("node_modules/{SCOPED}")];
        assert_eq!(
            entry["resolved"],
            format!("file:.socket/vendor/npm/{UUID_NEWER}/{SCOPED}-1.0.0.tgz"),
            "{tag}: the lock installs the newer patch"
        );
        assert!(
            !p.root().join(format!(".socket/vendor/npm/{UUID}")).exists(),
            "{tag}: the first patch's copy is swept"
        );
        let (code, env) = p.run_json(&["vendor", "--check"]);
        assert_eq!(code, 0, "{tag}: vendor --check: {env:#}");

        let (code, env) = p.run_json(&["rollback", "--yes"]);
        assert_eq!(code, 0, "{tag}: rollback: {env:#}");
        let entry = &p.lock()["packages"][format!("node_modules/{SCOPED}")];
        assert_eq!(
            (&entry["resolved"], &entry["integrity"]),
            (
                &json!(scoped_upstream_tarball(&p)),
                &json!(UPSTREAM_INTEGRITY)
            ),
            "{tag}: rollback restores the registry entry"
        );
        assert_eq!(vendor_ledger(&p), [], "{tag}: no ledger entry is left");
    }
}
