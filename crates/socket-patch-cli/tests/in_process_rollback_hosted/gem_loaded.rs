//! A bare hosted `rollback` over a Bundler monorepo: a nested project's
//! `Gemfile` loads the root one with `eval_gemfile`, and each project
//! keeps a lock of its own. The run undoes the root project first and the
//! nested one after it.
//!
//! The locks are the ones Bundler 2.1.4 wrote for this layout after a
//! hosted scan of the root project and a `bundle install` in the nested
//! one. Bundler < 2.2 lists every source in one `GEM` section, so in such
//! a lock only the `Gemfile` says which gem a patch source serves.

use std::path::Path;

use socket_patch_cli::commands::rollback::{run as rollback_run, RollbackArgs};

const UPSTREAM: &str = "https://rubygems.org/";
const TOKEN: &str = "44444444-4444-4444-8444-444444444444";
const VULN_UUID: &str = "10000000-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
const TINY_UUID: &str = "80000000-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
const NESTED: &str = "services/api";
const LOADS_ROOT: &str = "eval_gemfile \"../../Gemfile\"\n";

fn index(uuid: &str) -> String {
    format!("https://patch.test/patch-registry/gem/{TOKEN}/{uuid}/")
}

/// The root `Gemfile` before the scan.
fn pristine_gemfile() -> String {
    format!("source \"{UPSTREAM}\"\n\ngem \"vuln-gem\"\n")
}

/// The root `Gemfile` after the hosted scan: the direct gem has its patch
/// source, and the patched transitive gem has a line of its own.
fn hosted_gemfile() -> String {
    format!(
        "source \"{UPSTREAM}\"\n\ngem \"vuln-gem\", source: \"{}\"\n\ngem \"tiny-dep\", \
         \"1.0.0\", source: \"{}\", require: false # added by socket-patch (transitive \
         dependency)\n",
        index(VULN_UUID),
        index(TINY_UUID)
    )
}

/// The lock Bundler 2.1.4 writes for [`pristine_gemfile`].
fn pristine_lock() -> String {
    format!(
        "GEM\n  remote: {UPSTREAM}\n  specs:\n    tiny-dep (1.0.0)\n    vuln-gem (1.0.0)\n      \
         tiny-dep\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  vuln-gem\n\nBUNDLED WITH\n   2.1.4\n"
    )
}

/// The lock Bundler 2.1.4 writes for [`hosted_gemfile`], in the root
/// project and in the nested one alike: one `GEM` section with the three
/// sources.
fn merged_lock() -> String {
    format!(
        "GEM\n  remote: {UPSTREAM}\n  remote: {}\n  remote: {}\n  specs:\n    tiny-dep \
         (1.0.0)\n    vuln-gem (1.0.0)\n      tiny-dep\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  \
         tiny-dep (= 1.0.0)!\n  vuln-gem!\n\nBUNDLED WITH\n   2.1.4\n",
        index(VULN_UUID),
        index(TINY_UUID)
    )
}

/// The monorepo in a git checkout: a file above a project is read only
/// inside one.
fn write_monorepo(mono: &Path) {
    let nested = mono.join(NESTED);
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(mono.join("Gemfile"), hosted_gemfile()).unwrap();
    std::fs::write(mono.join("Gemfile.lock"), merged_lock()).unwrap();
    std::fs::write(nested.join("Gemfile"), LOADS_ROOT).unwrap();
    std::fs::write(nested.join("Gemfile.lock"), merged_lock()).unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(mono)
        .output()
        .expect("failed to run git init");
    assert!(init.status.success(), "git init: {init:?}");
}

/// A bare human rollback at `cwd`: the run over several project
/// directories is never a `--json` one.
async fn rollback(cwd: &Path, dry_run: bool) -> i32 {
    let args = RollbackArgs {
        targets: Vec::new(),
        common: socket_patch_cli::args::GlobalArgs {
            cwd: cwd.to_path_buf(),
            manifest_path: ".socket/manifest.json".to_string(),
            offline: true,
            yes: true,
            silent: true,
            dry_run,
            patch_server_url: Some("https://patch.test".to_string()),
            ..socket_patch_cli::args::GlobalArgs::default()
        },
        preserve_state: false,
    };
    let code = rollback_run(args).await;
    std::env::remove_var("SOCKET_OFFLINE");
    code
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// #2955: once the root project's rollback has taken the patch sources
/// out of the root `Gemfile`, nothing ties the nested lock's two patch
/// sources to their gems any more. The nested project's rollback used to
/// read that as wiring it cannot attribute and fail the run, after a
/// preview that reported no failure. It now undoes the pins the nested
/// lock held when the run began, as it does for a lock of Bundler 2.2 or
/// later, where each patch source has a section of its own.
#[tokio::test]
#[serial_test::serial]
async fn root_rollback_undoes_a_nested_projects_merged_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let mono = tmp.path().join("mono");
    write_monorepo(&mono);
    let nested = mono.join(NESTED);

    assert_eq!(rollback(&mono, true).await, 0, "the preview");
    assert_eq!(read(&mono.join("Gemfile")), hosted_gemfile());
    assert_eq!(read(&mono.join("Gemfile.lock")), merged_lock());
    assert_eq!(read(&nested.join("Gemfile.lock")), merged_lock());

    assert_eq!(rollback(&mono, false).await, 0, "the run");
    assert_eq!(read(&mono.join("Gemfile")), pristine_gemfile());
    assert_eq!(read(&mono.join("Gemfile.lock")), pristine_lock());
    assert_eq!(read(&nested.join("Gemfile")), LOADS_ROOT);
    let nested_lock = read(&nested.join("Gemfile.lock"));
    assert!(
        !nested_lock.contains("patch.test"),
        "the nested lock names no patch source:\n{nested_lock}"
    );
    // The entry of the line the scan added stays for `bundle install` to
    // drop, without its source pin: as in a lock of Bundler 2.2 or later.
    assert_eq!(
        nested_lock,
        pristine_lock().replace("  vuln-gem\n", "  tiny-dep (= 1.0.0)\n  vuln-gem\n")
    );
}

/// The pins a project held when the run began are kept only for the run's
/// own undo of a loaded project. A nested lock that was already out of
/// step with the root `Gemfile` before the run is still refused: nothing
/// says which gem its patch sources serve.
#[tokio::test]
#[serial_test::serial]
async fn a_nested_merged_lock_no_gemfile_explains_is_still_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let mono = tmp.path().join("mono");
    write_monorepo(&mono);
    let nested = mono.join(NESTED);
    std::fs::write(mono.join("Gemfile"), pristine_gemfile()).unwrap();
    std::fs::write(mono.join("Gemfile.lock"), pristine_lock()).unwrap();

    assert_eq!(rollback(&nested, false).await, 1);
    assert_eq!(read(&nested.join("Gemfile.lock")), merged_lock());
    assert_eq!(rollback(&mono, false).await, 1);
    assert_eq!(read(&nested.join("Gemfile.lock")), merged_lock());
    assert_eq!(read(&mono.join("Gemfile")), pristine_gemfile());
    assert_eq!(read(&mono.join("Gemfile.lock")), pristine_lock());
}
