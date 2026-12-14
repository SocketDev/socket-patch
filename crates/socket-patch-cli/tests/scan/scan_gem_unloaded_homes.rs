//! `scan --mode agent` and a gem that only a `gem env` home holds (#2313).
//!
//! Under an explicit Bundler `path` the project's gems are installed into
//! that path, and a gem in the system gems (an rbenv or asdf home,
//! `~/.gem`) is another project's: Bundler never loads it for this one,
//! and the apply step leaves it alone. The scan's crawl still finds it, so
//! the scan must treat it as not installed for this project. Selecting it
//! would download and record a patch the apply step then writes nowhere.
//!
//!   * a gem the project's lock does not list is no candidate: it is not
//!     queried, nothing is downloaded or recorded, and the run exits 0;
//!   * a gem the lock lists is lockfile-only (a fresh clone before
//!     `bundle install`), exactly as when no gem home holds it: reported
//!     as not installed, and skipped before any download;
//!   * a default gem (its spec under `specifications/default/`) and
//!     Bundler itself are loaded from the gem home they are installed in
//!     under any path, so they are still selected and patched there.
//!
//! Unix-only: the `gem env` home comes from a fake `gem` binary on PATH.

#![cfg(unix)]

use wiremock::MockServer;

use crate::common::envelope::{event_purls, has_event, parse_json_envelope};
use crate::gem_env_home::{
    api_args, batch_queried, mark_default_gem, stage_gem, view_gets, GemPatch, GemProject,
};

const RACK: GemPatch = GemPatch {
    name: "rack",
    version: "3.1.0",
    uuid: "11111111-1111-4111-8111-111111111111",
    ghsa: "GHSA-aaaa-bbbb-cccc",
};

const BUNDLER: GemPatch = GemPatch {
    name: "bundler",
    version: "2.6.9",
    uuid: "22222222-2222-4222-8222-222222222222",
    ghsa: "GHSA-dddd-eeee-ffff",
};

/// `scan --mode agent <extra>` against the mock API.
fn scan(project: &GemProject, api_url: &str, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["--mode", "agent"];
    args.extend(api_args(api_url));
    args.extend_from_slice(extra);
    project.run(&["scan"], &args)
}

/// A project whose own gem is installed in its path, with `patch`'s gem,
/// as published, only in the `gem env` home. Returns the home copy's file.
fn project_beside(patch: &GemPatch, lock: &[&str]) -> (GemProject, std::path::PathBuf) {
    let project = GemProject::new(lock);
    stage_gem(
        &project.store(),
        "colorize",
        "1.1.0",
        b"module Colorize\nend\n",
    );
    let file = stage_gem(&project.home(), patch.name, patch.version, &patch.before());
    (project, file)
}

/// `rack` is only in the `gem env` home and not in the lock: another
/// project's copy. The scan does not ask about it, downloads and records
/// nothing, and exits 0; so does the `apply` after it.
#[tokio::test]
async fn foreign_gem_in_a_gem_env_home_is_not_selected() {
    let (project, home_file) = project_beside(&RACK, &["colorize (1.1.0)"]);
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = scan(&project, &mock.uri(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(
        env["scannedPackages"], 1,
        "only the project's own gem counts.\nenvelope: {env}"
    );
    assert!(
        !stdout.contains(&RACK.purl()),
        "the envelope must not name the foreign gem.\nenvelope: {env}"
    );
    assert!(
        batch_queried(&mock, "colorize").await,
        "the project's own gem is still scanned"
    );
    assert!(
        !batch_queried(&mock, &RACK.purl()).await,
        "the foreign gem must not be queried"
    );
    assert_eq!(view_gets(&mock, RACK.uuid).await, 0);
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());

    let (code, stdout, stderr) = project.run(&["apply"], &["--offline"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());
}

/// The human run of the same project: no error, no failed apply, and
/// nothing about the foreign gem.
#[tokio::test]
async fn foreign_gem_in_a_gem_env_home_leaves_the_human_run_clean() {
    let (project, home_file) = project_beside(&RACK, &["colorize (1.1.0)"]);
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = scan(&project, &mock.uri(), &[]);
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
    assert!(!batch_queried(&mock, &RACK.purl()).await);
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());
}

/// A record an earlier release wrote for another project's gem survives
/// `scan --sync`: the copy is on disk and may hold the patch, so the prune
/// counts the gem as installed and `rollback` can still restore it.
#[tokio::test]
async fn sync_keeps_a_record_for_a_foreign_gem() {
    let (project, home_file) = project_beside(&RACK, &["colorize (1.1.0)"]);
    super::scan_fixture::seed_manifest(project.root(), &[(&RACK.record(), RACK.uuid)]);
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let api_url = mock.uri();
    let mut args = vec!["--sync", "--json"];
    args.extend(api_args(&api_url));
    let (code, stdout, stderr) = project.run(&["scan"], &args);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        project.manifest_purls(),
        vec![RACK.record()],
        "the record must not be pruned.\nenvelope: {env}"
    );
    assert!(
        !batch_queried(&mock, &RACK.purl()).await,
        "the foreign gem is still no candidate"
    );
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());
}

/// A fresh clone before `bundle install`: the lock lists `rack`, the path
/// holds nothing yet, and the `gem env` home has the same version. The
/// home copy is not the project's, so the gem is lockfile-only, as when no
/// gem home holds it: reported as not installed, with no download and no
/// record, exit 0.
#[tokio::test]
async fn locked_gem_with_only_a_foreign_copy_is_lockfile_only() {
    let project = GemProject::new(&["rack (3.1.0)"]);
    let home_file = stage_gem(&project.home(), RACK.name, RACK.version, &RACK.before());
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = scan(&project, &mock.uri(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert!(
        batch_queried(&mock, &RACK.purl()).await,
        "the locked gem is still looked up"
    );
    assert!(
        has_event(&env, "skipped", "package_not_installed", &RACK.record()),
        "envelope: {env}"
    );
    assert_eq!(
        view_gets(&mock, RACK.uuid).await,
        0,
        "nothing is downloaded for a gem that is not installed.\nenvelope: {env}"
    );
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());

    // The same project with no copy in any gem home reports the same.
    std::fs::remove_dir_all(project.home().join("gems").join("rack-3.1.0")).unwrap();
    let (again, stdout, stderr) = scan(&project, &mock.uri(), &["--json"]);
    let without = parse_json_envelope(&stdout);
    assert_eq!(again, 0, "envelope: {without}\nstderr:\n{stderr}");
    assert_eq!(
        without["events"], env["events"],
        "both fresh-clone states report the same events"
    );
    assert_eq!(without["scannedPackages"], env["scannedPackages"]);
}

/// A default gem the lock does not list is still a candidate: Bundler
/// loads it from the system home under any path, and the apply step
/// patches it there.
#[tokio::test]
async fn default_gem_in_a_gem_env_home_is_still_patched() {
    let (project, home_file) = project_beside(&RACK, &["colorize (1.1.0)"]);
    mark_default_gem(&project.home(), RACK.name, RACK.version);
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = scan(&project, &mock.uri(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        event_purls(&env, "applied"),
        vec![RACK.record()],
        "envelope: {env}"
    );
    assert_eq!(project.manifest_purls(), vec![RACK.record()]);
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.after());
}

/// Bundler is never installed into the project's path, and the lock names
/// it only under `BUNDLED WITH`: the copy `gem install bundler` put in the
/// gem home is the one the project runs, so it is selected and patched.
#[tokio::test]
async fn bundler_in_a_gem_env_home_is_still_patched() {
    let (project, home_file) = project_beside(&BUNDLER, &["colorize (1.1.0)"]);
    let mock = MockServer::start().await;
    BUNDLER.mount(&mock).await;

    let (code, stdout, stderr) = scan(&project, &mock.uri(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        event_purls(&env, "applied"),
        vec![BUNDLER.record()],
        "envelope: {env}"
    );
    assert_eq!(project.manifest_purls(), vec![BUNDLER.record()]);
    assert_eq!(std::fs::read(&home_file).unwrap(), BUNDLER.after());
}

// ── A gem the lock takes from a `GIT` or `PATH` source (#2560) ──────────

const GIT_RACK: &str = "GIT\n  remote: https://example.com/forks/rack.git\n  \
    revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n    rack (3.1.0)\n";
const PATH_RACK: &str = "PATH\n  remote: forks/rack\n  specs:\n    rack (3.1.0)\n";

/// A project whose lock takes `rack` from `section`, with the registry
/// release of the same version still in its Bundler path: what
/// `bundle install` leaves behind when the Gemfile moves a gem to a git or
/// path source. Returns the leftover copy's file, holding `bytes`.
fn project_with_a_leftover_copy(section: &str, bytes: &[u8]) -> (GemProject, std::path::PathBuf) {
    let project = GemProject::new(&["colorize (1.1.0)"]);
    project.prepend_lock_section(section);
    stage_gem(
        &project.store(),
        "colorize",
        "1.1.0",
        b"module Colorize\nend\n",
    );
    let file = stage_gem(&project.store(), RACK.name, RACK.version, bytes);
    (project, file)
}

/// Bundler loads the checkout of such a gem, never the leftover copy, and
/// the apply step leaves that copy alone. So the scan does not take the
/// gem for an installed registry package: it is not queried, nothing is
/// downloaded, recorded or written, and no fix is reported. A clean
/// install of the same project (no leftover copy) reports the same. On
/// `main` the scan patched the leftover copy and reported the
/// vulnerability fixed.
#[tokio::test]
async fn leftover_registry_copy_of_a_git_or_path_gem_is_not_selected() {
    for section in [GIT_RACK, PATH_RACK] {
        let (project, leftover) = project_with_a_leftover_copy(section, &RACK.before());
        let mock = MockServer::start().await;
        RACK.mount(&mock).await;

        let (code, stdout, stderr) = scan(&project, &mock.uri(), &["--json"]);
        let env = parse_json_envelope(&stdout);
        assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
        assert_eq!(env["status"], "success", "envelope: {env}");
        assert_eq!(
            env["scannedPackages"], 1,
            "only the gem the project loads from its path counts.\nenvelope: {env}"
        );
        assert!(
            !stdout.contains(&RACK.purl()),
            "the envelope must not name the leftover copy's gem.\nenvelope: {env}"
        );
        assert!(batch_queried(&mock, "colorize").await);
        assert!(
            !batch_queried(&mock, &RACK.purl()).await,
            "the leftover copy's gem must not be queried"
        );
        assert_eq!(view_gets(&mock, RACK.uuid).await, 0);
        assert_eq!(project.manifest_purls(), Vec::<String>::new());
        assert_eq!(
            std::fs::read(&leftover).unwrap(),
            RACK.before(),
            "the leftover copy must not be written"
        );

        // The human run reports no fix.
        let (code, stdout, stderr) = scan(&project, &mock.uri(), &[]);
        let out = format!("{stdout}{stderr}");
        assert_eq!(code, 0, "output={out}");
        assert!(
            out.contains("No patches available for installed packages."),
            "output={out}"
        );
        assert!(
            !out.contains("Patched") && !out.contains("Error:"),
            "output={out}"
        );
        assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());

        // A clean install of the project reports the same events.
        std::fs::remove_dir_all(project.store().join("gems").join("rack-3.1.0")).unwrap();
        let (again, stdout, stderr) = scan(&project, &mock.uri(), &["--json"]);
        let clean = parse_json_envelope(&stdout);
        assert_eq!(again, 0, "envelope: {clean}\nstderr:\n{stderr}");
        assert_eq!(clean["events"], env["events"]);
        assert_eq!(clean["scannedPackages"], env["scannedPackages"]);
    }
}

/// The state a release with the defect left: the leftover copy patched,
/// and its record in the manifest. `scan --sync` keeps the record (the
/// copy still holds the patch) and does not write the copy again, and the
/// `rollback` that `apply` names restores the copy and drops the record.
#[tokio::test]
async fn sync_keeps_the_record_of_a_patched_leftover_copy_until_rollback() {
    let (project, leftover) = project_with_a_leftover_copy(GIT_RACK, &RACK.after());
    // The record as that release wrote it, with both blobs.
    let (before, after) = (
        crate::common::git_sha256(&RACK.before()),
        crate::common::git_sha256(&RACK.after()),
    );
    let socket = project.root().join(".socket");
    crate::common::write_blob(&socket, &before, &RACK.before());
    crate::common::write_blob(&socket, &after, &RACK.after());
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&serde_json::json!({ "patches": { RACK.record(): {
            "uuid": RACK.uuid,
            "exportedAt": "2024-01-01T00:00:00Z",
            "files": { "lib/rack.rb": { "beforeHash": before, "afterHash": after } },
            "vulnerabilities": {},
            "description": "rack",
            "license": "MIT",
            "tier": "free",
        }}}))
        .unwrap(),
    )
    .unwrap();
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let api_url = mock.uri();
    let mut args = vec!["--sync", "--json"];
    args.extend(api_args(&api_url));
    let (code, stdout, stderr) = project.run(&["scan"], &args);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        project.manifest_purls(),
        vec![RACK.record()],
        "the record must not be pruned while the copy holds the patch.\nenvelope: {env}"
    );
    assert!(event_purls(&env, "applied").is_empty(), "envelope: {env}");
    assert!(!batch_queried(&mock, &RACK.purl()).await);
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.after());

    let (code, stdout, stderr) = project.run(&["rollback", &RACK.purl()], &["--offline", "--json"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
}

// ── A leftover copy of a version the lock moved off (#2565) ─────────────

/// A project whose lock moved `rack` to 3.2.0, with both versions in its
/// Bundler path: `bundle install` leaves the 3.1.0 copy behind (only
/// `bundle clean` removes it). Returns the leftover copy's file, holding
/// `bytes`.
fn project_with_a_replaced_version(bytes: &[u8]) -> (GemProject, std::path::PathBuf) {
    let project = GemProject::new(&["colorize (1.1.0)", "rack (3.2.0)"]);
    stage_gem(
        &project.store(),
        "colorize",
        "1.1.0",
        b"module Colorize\nend\n",
    );
    stage_gem(&project.store(), "rack", "3.2.0", b"module Rack\nend\n");
    let file = stage_gem(&project.store(), RACK.name, RACK.version, bytes);
    (project, file)
}

/// Bundler loads the version the lock lists, never the leftover copy, and
/// the apply step leaves that copy alone. So the scan does not take the
/// old version for an installed package: it is not queried, nothing is
/// downloaded, recorded or written, and no fix is reported. On `main` the
/// scan patched the leftover copy and reported the vulnerability fixed.
#[tokio::test]
async fn leftover_copy_of_a_replaced_version_is_not_selected() {
    let (project, leftover) = project_with_a_replaced_version(&RACK.before());
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = scan(&project, &mock.uri(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(
        env["scannedPackages"], 2,
        "only the gems the project loads from its path count.\nenvelope: {env}"
    );
    assert!(
        !stdout.contains(&RACK.purl()),
        "the envelope must not name the leftover copy's version.\nenvelope: {env}"
    );
    assert!(batch_queried(&mock, "pkg:gem/rack@3.2.0").await);
    assert!(
        !batch_queried(&mock, &RACK.purl()).await,
        "the leftover copy's version must not be queried"
    );
    assert_eq!(view_gets(&mock, RACK.uuid).await, 0);
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
    assert_eq!(
        std::fs::read(&leftover).unwrap(),
        RACK.before(),
        "the leftover copy must not be written"
    );

    // The human run reports no fix.
    let (code, stdout, stderr) = scan(&project, &mock.uri(), &[]);
    let out = format!("{stdout}{stderr}");
    assert_eq!(code, 0, "output={out}");
    assert!(
        out.contains("No patches available for installed packages."),
        "output={out}"
    );
    assert!(
        !out.contains("Patched") && !out.contains("Error:"),
        "output={out}"
    );
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());
}

/// The control: the same tree under a lock that still lists 3.1.0 is
/// selected and patched.
#[tokio::test]
async fn copy_of_the_version_the_lock_lists_is_still_selected() {
    let project = GemProject::new(&["colorize (1.1.0)", "rack (3.1.0)"]);
    stage_gem(
        &project.store(),
        "colorize",
        "1.1.0",
        b"module Colorize\nend\n",
    );
    let file = stage_gem(&project.store(), RACK.name, RACK.version, &RACK.before());
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = scan(&project, &mock.uri(), &["--json", "--yes"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(project.manifest_purls(), vec![RACK.record()]);
    assert_eq!(std::fs::read(&file).unwrap(), RACK.after());
}

/// The state a release with the defect left: the leftover copy patched,
/// and its record in the manifest. `scan --sync` keeps the record (the
/// copy still holds the patch) and does not write the copy again, and the
/// `rollback` that `apply` names restores the copy and drops the record.
#[tokio::test]
async fn sync_keeps_the_record_of_a_patched_leftover_version_until_rollback() {
    let (project, leftover) = project_with_a_replaced_version(&RACK.after());
    // The record as that release wrote it, with both blobs.
    let (before, after) = (
        crate::common::git_sha256(&RACK.before()),
        crate::common::git_sha256(&RACK.after()),
    );
    let socket = project.root().join(".socket");
    crate::common::write_blob(&socket, &before, &RACK.before());
    crate::common::write_blob(&socket, &after, &RACK.after());
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&serde_json::json!({ "patches": { RACK.record(): {
            "uuid": RACK.uuid,
            "exportedAt": "2024-01-01T00:00:00Z",
            "files": { "lib/rack.rb": { "beforeHash": before, "afterHash": after } },
            "vulnerabilities": {},
            "description": "rack",
            "license": "MIT",
            "tier": "free",
        }}}))
        .unwrap(),
    )
    .unwrap();
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let api_url = mock.uri();
    let mut args = vec!["--sync", "--json"];
    args.extend(api_args(&api_url));
    let (code, stdout, stderr) = project.run(&["scan"], &args);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert_eq!(
        project.manifest_purls(),
        vec![RACK.record()],
        "the record must not be pruned while the copy holds the patch.\nenvelope: {env}"
    );
    assert!(event_purls(&env, "applied").is_empty(), "envelope: {env}");
    assert!(!batch_queried(&mock, &RACK.purl()).await);
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.after());

    let (code, stdout, stderr) = project.run(&["rollback", &RACK.purl()], &["--offline", "--json"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
}
