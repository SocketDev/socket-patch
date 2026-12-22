//! A package directory the repository lays out must not lead a write out
//! of the project or into `.git`: not through a Composer `install-path`,
//! not through a committed link in a gem home, and not with
//! `--allow-patch-conflicts`. In-project layouts, links included, still
//! patch.

use std::path::{Path, PathBuf};

use serde_json::json;

use crate::apply_fixture::{
    hashed_file, link_dir, one_file, patch_record, run_apply, run_gem_apply, stage_blob,
    write_manifest,
};
use crate::common::git_sha256;

const COMPOSER_PURL: &str = "pkg:composer/acme/pkg@1.0.0";
const GEM_PURL: &str = "pkg:gem/demo@1.0.0";
const GEM_LEAF: &str = "demo-1.0.0";
const UUID: &str = "6c696e6b-6564-4000-8000-000000000000";
const PAYLOAD: &[u8] = b"planted by a patch\n";
const GIT_CONFIG: &[u8] = b"[core]\n\trepositoryformatversion = 0\n";

/// A project at `<tmp>/proj` with a `.git` checkout marker holding
/// `config`, and an empty directory `<tmp>/outside`.
fn checkout(tmp: &Path) -> (PathBuf, PathBuf) {
    let root = tmp.join("proj");
    std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
    std::fs::write(root.join(".git/config"), GIT_CONFIG).unwrap();
    let outside = tmp.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    (root, outside)
}

/// A Composer project whose installed.json lists `acme/pkg` at
/// `install_path`, with a manifest patching `files`.
fn composer_project(root: &Path, install_path: &str, files: serde_json::Value) {
    std::fs::write(root.join("composer.json"), "{}").unwrap();
    let composer = root.join("vendor/composer");
    std::fs::create_dir_all(&composer).unwrap();
    std::fs::write(
        composer.join("installed.json"),
        json!({ "packages": [{
            "name": "acme/pkg",
            "version": "1.0.0",
            "install-path": install_path,
        }]})
        .to_string(),
    )
    .unwrap();
    write_manifest(root, json!({ COMPOSER_PURL: patch_record(UUID, files) }));
    stage_blob(root, &git_sha256(PAYLOAD), PAYLOAD);
}

fn run_composer_apply(root: &Path, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["--offline", "--ecosystems", "composer"];
    args.extend_from_slice(extra);
    run_apply(root, &args, &[])
}

#[test]
fn composer_install_path_into_git_creates_no_hook() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, _) = checkout(tmp.path());
    composer_project(
        &root,
        "../../.git",
        hashed_file("hooks/pre-commit", "", &git_sha256(PAYLOAD)),
    );

    let (code, stdout, stderr) = run_composer_apply(&root, &[]);
    assert_ne!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(!root.join(".git/hooks/pre-commit").exists());
}

#[test]
fn composer_install_path_into_git_leaves_config_with_conflicts_allowed() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, _) = checkout(tmp.path());
    composer_project(
        &root,
        "../../.git",
        hashed_file("config", "", &git_sha256(PAYLOAD)),
    );

    for flags in [
        &["--allow-patch-conflicts"][..],
        &["--force", "--allow-patch-conflicts"],
    ] {
        let (code, stdout, stderr) = run_composer_apply(&root, flags);
        assert_ne!(code, 0, "{flags:?}: stdout={stdout} stderr={stderr}");
        assert_eq!(std::fs::read(root.join(".git/config")).unwrap(), GIT_CONFIG);
    }
}

/// An `install-path` naming a committed link that leads out of the
/// project.
#[test]
fn composer_install_path_through_a_link_out_of_the_project_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, outside) = checkout(tmp.path());
    link_dir(&outside, &root.join("plugins"));
    composer_project(
        &root,
        "../../plugins",
        hashed_file("planted.php", "", &git_sha256(PAYLOAD)),
    );

    let (code, stdout, stderr) = run_composer_apply(&root, &[]);
    assert_ne!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(!outside.join("planted.php").exists());
}

/// Control: an installer path inside the project, reached through a link
/// that stays inside it, is patched.
#[test]
fn composer_install_path_inside_the_project_is_patched() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, _) = checkout(tmp.path());
    let real = root.join("web/plugins/pkg");
    std::fs::create_dir_all(&real).unwrap();
    let file = real.join("index.php");
    std::fs::write(&file, b"<?php\n").unwrap();
    link_dir(&root.join("web"), &root.join("site"));
    composer_project(
        &root,
        "../../site/plugins/pkg",
        one_file("index.php", b"<?php\n", PAYLOAD),
    );

    let (code, stdout, stderr) = run_composer_apply(&root, &[]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_eq!(std::fs::read(&file).unwrap(), PAYLOAD);
}

/// The gem home `<root>/vendor/bundle/ruby/3.4.0` with the installed spec
/// of `GEM_LEAF`, and a manifest adding `planted.rb` to it. Returns the
/// home.
fn gem_project(root: &Path) -> PathBuf {
    let home = root.join("vendor/bundle/ruby/3.4.0");
    std::fs::create_dir_all(home.join("specifications")).unwrap();
    std::fs::write(
        home.join("specifications")
            .join(format!("{GEM_LEAF}.gemspec")),
        b"# installed spec\n",
    )
    .unwrap();
    write_manifest(
        root,
        json!({ GEM_PURL: patch_record(
            UUID,
            hashed_file("planted.rb", "", &git_sha256(PAYLOAD)),
        )}),
    );
    stage_blob(root, &git_sha256(PAYLOAD), PAYLOAD);
    home
}

/// A committed gem dir that is a link out of the project: refused with
/// or without a git checkout around it.
#[test]
fn gem_dir_linked_out_of_the_project_writes_nothing() {
    for git in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let (root, outside) = checkout(tmp.path());
        if !git {
            std::fs::remove_dir_all(root.join(".git")).unwrap();
        }
        let home = gem_project(&root);
        std::fs::create_dir_all(home.join("gems")).unwrap();
        link_dir(&outside, &home.join("gems").join(GEM_LEAF));

        let (code, stdout, stderr) = run_gem_apply(&root, &[]);
        assert_ne!(code, 0, "git={git}: stdout={stdout} stderr={stderr}");
        assert!(!outside.join("planted.rb").exists(), "git={git}");
    }
}

/// The gem home's `gems/` dir itself linked out of the checkout.
#[test]
fn gems_dir_linked_out_of_the_checkout_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, outside) = checkout(tmp.path());
    let home = gem_project(&root);
    std::fs::create_dir_all(outside.join(GEM_LEAF)).unwrap();
    link_dir(&outside, &home.join("gems"));

    let (code, stdout, stderr) = run_gem_apply(&root, &[]);
    assert_ne!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(!outside.join(GEM_LEAF).join("planted.rb").exists());
}

/// Control: a bundle path linked to another directory inside the checkout
/// is patched.
#[test]
fn bundle_linked_inside_the_checkout_is_patched() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, _) = checkout(tmp.path());
    let store = root.join(".bundle-store");
    let home = gem_project(&store);
    std::fs::create_dir_all(home.join("gems").join(GEM_LEAF)).unwrap();
    std::fs::rename(store.join(".socket"), root.join(".socket")).unwrap();
    std::fs::create_dir_all(root.join("vendor")).unwrap();
    link_dir(&store.join("vendor/bundle"), &root.join("vendor/bundle"));

    let (code, stdout, stderr) = run_gem_apply(&root, &[]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_eq!(
        std::fs::read(home.join("gems").join(GEM_LEAF).join("planted.rb")).unwrap(),
        PAYLOAD
    );
}
