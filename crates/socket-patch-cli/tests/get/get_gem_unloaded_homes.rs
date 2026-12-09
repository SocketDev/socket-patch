//! `get` in agent mode and a gem that only a `gem env` home holds (#2313).
//!
//! Under an explicit Bundler `path` a gem in the system gems is another
//! project's: Bundler never loads it for this one, and the apply step
//! leaves it alone. So `get` must not take it for an installed package:
//!
//!   * a package NAME resolves among the installed packages, and such a
//!     gem is not one of them;
//!   * an ADVISORY is narrowed to the versions installed here, and such a
//!     gem's version is not one of them: a calm `package_not_installed`
//!     skip, as for a version that is installed nowhere;
//!   * an exact PURL is never narrowed, for any package: its patch is
//!     recorded, and the apply step says where the gem is and why it was
//!     left alone;
//!   * Bundler itself is loaded from the gem home it is installed in under
//!     any path, so its name still resolves and it is patched there.
//!
//! Unix-only: the `gem env` home comes from a fake `gem` binary on PATH.

#![cfg(unix)]

use std::path::PathBuf;

use wiremock::MockServer;

use crate::common::envelope::{event_purls, has_event, parse_json_envelope};
use crate::gem_env_home::{api_args, stage_gem, view_gets, GemPatch, GemProject};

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

/// `get <identifier> --mode agent <extra>` against the mock API.
fn get(
    project: &GemProject,
    api_url: &str,
    identifier: &str,
    extra: &[&str],
) -> (i32, String, String) {
    let mut args = vec!["--mode", "agent", "--yes"];
    args.extend(api_args(api_url));
    args.extend_from_slice(extra);
    project.run(&["get", identifier], &args)
}

/// A project whose own gem is installed in its path and whose lock lists
/// nothing else, with `patch`'s gem, as published, only in the `gem env`
/// home. Returns the home copy's file.
fn project_beside(patch: &GemPatch) -> (GemProject, PathBuf) {
    let project = GemProject::new(&["colorize (1.1.0)"]);
    stage_gem(
        &project.store(),
        "colorize",
        "1.1.0",
        b"module Colorize\nend\n",
    );
    let file = stage_gem(&project.home(), patch.name, patch.version, &patch.before());
    (project, file)
}

/// `get rack`, with `rack` only in the gem home: the name matches no
/// package of this project. Nothing is downloaded or recorded, exit 0.
#[tokio::test]
async fn name_of_a_foreign_gem_matches_no_installed_package() {
    let (project, home_file) = project_beside(&RACK);
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = get(&project, &mock.uri(), "rack", &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("No packages matching \"rack\" found."),
        "stdout={stdout}"
    );
    assert_eq!(view_gets(&mock, RACK.uuid).await, 0);
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());
}

/// `get rack --save-only` records a patch and applies nothing, so it has
/// no installed copy to ask for: the name resolves from the crawl as it
/// always did, and the patch is recorded, as by advisory or by purl.
#[tokio::test]
async fn save_only_records_a_foreign_gem_by_name() {
    let (project, home_file) = project_beside(&RACK);
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = get(&project, &mock.uri(), "rack", &["--save-only"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert_eq!(project.manifest_purls(), vec![RACK.record()]);
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());
}

/// `get <GHSA>` for an advisory patched in `rack 3.1.0`, with that version
/// only in the gem home: narrowed away as not installed here, the calm
/// skip a version installed nowhere gets. No download, no record, exit 0.
#[tokio::test]
async fn advisory_for_a_foreign_gem_is_narrowed_as_not_installed() {
    let (project, home_file) = project_beside(&RACK);
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = get(&project, &mock.uri(), RACK.ghsa, &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert!(
        has_event(&env, "skipped", "package_not_installed", &RACK.record()),
        "envelope: {env}"
    );
    assert_eq!(view_gets(&mock, RACK.uuid).await, 0);
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());

    // The version installed in no gem home at all reads the same.
    std::fs::remove_dir_all(project.home().join("gems").join("rack-3.1.0")).unwrap();
    let (again, stdout, stderr) = get(&project, &mock.uri(), RACK.ghsa, &["--json"]);
    let absent = parse_json_envelope(&stdout);
    assert_eq!(again, 0, "envelope: {absent}\nstderr:\n{stderr}");
    assert_eq!(absent["events"], env["events"]);
}

/// `get pkg:gem/rack@3.1.0`: an exact purl is not narrowed to what is
/// installed. The patch is recorded, and the apply step leaves the other
/// project's copy alone with the skip that names it, exit 0.
#[tokio::test]
async fn exact_purl_of_a_foreign_gem_is_recorded_and_its_copy_left_alone() {
    let (project, home_file) = project_beside(&RACK);
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = get(&project, &mock.uri(), &RACK.purl(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert!(
        has_event(
            &env,
            "skipped",
            "gem_other_project_copy_skipped",
            &RACK.record()
        ),
        "envelope: {env}"
    );
    assert!(event_purls(&env, "applied").is_empty(), "envelope: {env}");
    assert_eq!(project.manifest_purls(), vec![RACK.record()]);
    assert_eq!(std::fs::read(&home_file).unwrap(), RACK.before());
}

/// `get bundler`: Bundler is never installed into the project's path. The
/// copy in the gem home is the one the project runs, so the name resolves
/// to it and it is patched.
#[tokio::test]
async fn name_of_bundler_resolves_to_the_gem_home_copy() {
    let (project, home_file) = project_beside(&BUNDLER);
    let mock = MockServer::start().await;
    BUNDLER.mount(&mock).await;

    let (code, stdout, stderr) = get(&project, &mock.uri(), "bundler", &["--json"]);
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

/// The lock takes `rack` from a `GIT` section, and the registry release of
/// the same version is still in the project's Bundler path (left by the
/// install from before the Gemfile changed). Bundler loads the checkout.
/// `get rack` finds no installed package of that name, an advisory skips
/// the version as not installed, and an exact purl is recorded with the
/// skip that names the lock section: none writes the leftover copy. On
/// `main` each patched it and reported success.
#[tokio::test]
async fn leftover_registry_copy_of_a_git_gem_is_not_patched() {
    let project = GemProject::new(&["colorize (1.1.0)"]);
    project.prepend_lock_section(
        "GIT\n  remote: https://example.com/forks/rack.git\n  \
         revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n    rack (3.1.0)\n",
    );
    stage_gem(
        &project.store(),
        "colorize",
        "1.1.0",
        b"module Colorize\nend\n",
    );
    let leftover = stage_gem(&project.store(), RACK.name, RACK.version, &RACK.before());
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = get(&project, &mock.uri(), "rack", &[]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("No packages matching \"rack\" found."),
        "stdout={stdout}"
    );
    assert_eq!(view_gets(&mock, RACK.uuid).await, 0);
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());

    // An advisory is narrowed to the versions installed here, and this
    // one is not: the calm skip, with no download and no record.
    let (code, stdout, stderr) = get(&project, &mock.uri(), RACK.ghsa, &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert!(
        has_event(&env, "skipped", "package_not_installed", &RACK.record()),
        "envelope: {env}"
    );
    assert_eq!(view_gets(&mock, RACK.uuid).await, 0);
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());

    let (code, stdout, stderr) = get(&project, &mock.uri(), &RACK.purl(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert!(event_purls(&env, "applied").is_empty(), "envelope: {env}");
    assert!(
        has_event(
            &env,
            "skipped",
            "gem_other_project_copy_skipped",
            &RACK.record()
        ),
        "envelope: {env}"
    );
    assert!(
        stdout.contains("the project's lock takes rack from its `GIT` section"),
        "the skip must name the lock section.\nenvelope: {env}"
    );
    assert_eq!(project.manifest_purls(), vec![RACK.record()]);
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());
}

// ── A leftover copy of a version the lock moved off (#2565) ─────────────

/// The lock moved `rack` to 3.2.0, and the 3.1.0 copy is still in the
/// project's Bundler path (`bundle install` leaves it there). Bundler
/// loads 3.2.0. An advisory skips the old version as not installed, and
/// an exact purl is recorded with the skip that names the version the
/// lock resolves: neither writes the leftover copy. On `main` each
/// patched it and reported success.
#[tokio::test]
async fn leftover_copy_of_a_replaced_version_is_not_patched() {
    let project = GemProject::new(&["colorize (1.1.0)", "rack (3.2.0)"]);
    stage_gem(
        &project.store(),
        "colorize",
        "1.1.0",
        b"module Colorize\nend\n",
    );
    stage_gem(&project.store(), "rack", "3.2.0", b"module Rack\nend\n");
    let leftover = stage_gem(&project.store(), RACK.name, RACK.version, &RACK.before());
    let mock = MockServer::start().await;
    RACK.mount(&mock).await;

    let (code, stdout, stderr) = get(&project, &mock.uri(), RACK.ghsa, &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert!(event_purls(&env, "applied").is_empty(), "envelope: {env}");
    assert_eq!(view_gets(&mock, RACK.uuid).await, 0);
    assert_eq!(project.manifest_purls(), Vec::<String>::new());
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());

    let (code, stdout, stderr) = get(&project, &mock.uri(), &RACK.purl(), &["--json"]);
    let env = parse_json_envelope(&stdout);
    assert_eq!(code, 0, "envelope: {env}\nstderr:\n{stderr}");
    assert!(event_purls(&env, "applied").is_empty(), "envelope: {env}");
    assert!(
        has_event(
            &env,
            "skipped",
            "gem_other_project_copy_skipped",
            &RACK.record()
        ),
        "envelope: {env}"
    );
    assert!(
        stdout.contains("the project's lock resolves rack at 3.2.0"),
        "the skip must name the locked version.\nenvelope: {env}"
    );
    assert_eq!(project.manifest_purls(), vec![RACK.record()]);
    assert_eq!(std::fs::read(&leftover).unwrap(), RACK.before());
}
