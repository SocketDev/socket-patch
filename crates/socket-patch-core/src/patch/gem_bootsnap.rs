//! bootsnap's load path cache after an in-place gem patch that adds a file
//! (#2553).
//!
//! bootsnap keeps a list of the files of every load path directory in
//! `<cache dir>/bootsnap/load-path-cache`. A directory under a gem home is
//! "stable" to it: listed once and never looked at again, because an
//! installed gem does not change. Agent mode changes one in place. When a
//! patch adds a file and the patched code loads it, an app that boots over
//! a cache from before the patch does not find it. Up to bootsnap 1.17.0
//! a feature the cache does not hold raises `LoadError` outside development
//! mode, so the app does not boot; from 1.17.1 it is handed to Ruby's own
//! `require`, which finds the file.
//!
//! The cache is a derived file bootsnap writes again on the next boot, so
//! the apply removes the one it can find (as it removes a patched Python
//! module's stale bytecode) and names it, for the copies it cannot find: a
//! cache directory set in the app's code, a CI cache, another host.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::crawlers::ruby_crawler::bundler_loaded_lock_in;
use crate::crawlers::Ecosystem;
use crate::manifest::schema::PatchFileInfo;
use crate::vendor::lock_inventory::ProjectView;

/// The run warning's code.
pub const STALE_CACHE_CODE: &str = "gem_bootsnap_cache_stale";

/// The first bootsnap release whose `require` falls back to Ruby's own
/// lookup, in every mode, for a feature its cache does not hold.
const FIRST_SAFE: [u64; 3] = [1, 17, 1];

/// Whether a write of `written` (the patch-file keys a run wrote) under the
/// gem record `purl` put a file where there was none: an entry of `files`
/// with no `beforeHash`. Only such a write leaves bootsnap's list of the
/// gem's files short; a changed file is found by its path as before.
pub fn adds_a_gem_file(
    purl: &str,
    files: &HashMap<String, PatchFileInfo>,
    written: &[String],
) -> bool {
    Ecosystem::from_purl(purl) == Some(Ecosystem::Gem)
        && written
            .iter()
            .any(|key| files.get(key).is_some_and(|f| f.before_hash.is_empty()))
}

/// After an in-place gem patch added a file: remove the bootsnap load path
/// cache of the project at `root` when its bootsnap is one that fails over
/// a stale cache, and return the run warning `(code, detail)` that says so.
///
/// `None` when the lock bundler loads holds bootsnap 1.17.1 or later, or no
/// bootsnap; and when that lock cannot be read and no cache is there.
pub async fn clear_stale_load_path_cache(root: &Path) -> Option<(&'static str, String)> {
    let cache_dir = std::env::var_os("BOOTSNAP_CACHE_DIR");
    clear_stale_load_path_cache_with_env(root, cache_dir.as_deref()).await
}

/// [`clear_stale_load_path_cache`] with `BOOTSNAP_CACHE_DIR` passed
/// explicitly (hermetic tests).
pub(crate) async fn clear_stale_load_path_cache_with_env(
    root: &Path,
    cache_dir_env: Option<&OsStr>,
) -> Option<(&'static str, String)> {
    let locked = locked_bootsnap(root).await;
    let version = match &locked {
        Locked::Version(version) if is_safe(version) => return None,
        Locked::Version(version) => Some(version.as_str()),
        Locked::Absent => return None,
        Locked::Unknown => None,
    };

    let mut removed = Vec::new();
    let mut failed = Vec::new();
    for path in load_path_caches(root, cache_dir_env) {
        // bootsnap writes a regular file. Anything else is not its cache.
        let is_file = tokio::fs::symlink_metadata(&path)
            .await
            .is_ok_and(|m| m.is_file());
        if !is_file {
            continue;
        }
        match tokio::fs::remove_file(&path).await {
            Ok(()) => removed.push(path.display().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failed.push(format!("{} ({e})", path.display())),
        }
    }
    if version.is_none() && removed.is_empty() && failed.is_empty() {
        return None;
    }

    let bootsnap = match version {
        Some(version) => format!("the project's bootsnap {version}"),
        None => "bootsnap".to_string(),
    };
    let mut detail = format!(
        "A gem patch added a file to an installed gem, and {bootsnap} lists a gem's files \
         once: over a load path cache from before the patch, bootsnap 1.17.0 and older fail \
         to boot the app outside development mode (`cannot load such file`). "
    );
    if !removed.is_empty() {
        detail.push_str(&format!(
            "Removed {} (bootsnap writes it again on the next boot). ",
            removed.join(", ")
        ));
    }
    if !failed.is_empty() {
        detail.push_str(&format!("Could not remove {}. ", failed.join(", ")));
    }
    detail.push_str(
        "Delete any other copy of that cache (a cache directory set in the app, a CI cache \
         of tmp/cache, another host), or move bootsnap to 1.17.1 or later",
    );
    Some((STALE_CACHE_CODE, detail))
}

/// What the lock bundler loads says of bootsnap.
enum Locked {
    Version(String),
    /// The lock was read and does not hold bootsnap.
    Absent,
    /// No lock socket-patch reads, or one it could not read.
    Unknown,
}

async fn locked_bootsnap(root: &Path) -> Locked {
    let view = ProjectView::Disk(root);
    let Some(lock) = bundler_loaded_lock_in(&view).await else {
        return Locked::Unknown;
    };
    let Ok(text) = view.read_text(lock).await else {
        return Locked::Unknown;
    };
    // A lock can hold one release of a gem; were it to list two, the
    // older decides.
    crate::formats::gem::locked_specs(&text)
        .into_iter()
        .filter(|(name, _)| *name == "bootsnap")
        .map(|(_, version)| version)
        .min_by_key(|version| numeric_prefix(version))
        .map_or(Locked::Absent, |version| {
            Locked::Version(version.to_string())
        })
}

/// Whether `version` is a bootsnap release that boots over a stale cache.
/// One whose leading segments are not numbers is not known to be.
fn is_safe(version: &str) -> bool {
    let parts = numeric_prefix(version);
    !parts.is_empty() && parts >= FIRST_SAFE.to_vec()
}

/// The leading numeric segments of a gem version, padded to three
/// (`1.17` is `1.17.0`; `1.18.0.rc1` is `1.18.0`).
fn numeric_prefix(version: &str) -> Vec<u64> {
    let mut parts: Vec<u64> = version
        .split('.')
        .map_while(|part| part.parse().ok())
        .collect();
    if !parts.is_empty() {
        while parts.len() < 3 {
            parts.push(0);
        }
    }
    parts
}

/// Where bootsnap keeps the load path cache of the app at `root`:
/// `bootsnap/load-path-cache` under the cache directory `bootsnap/setup`
/// uses (`BOOTSNAP_CACHE_DIR`, else `tmp/cache`), and the
/// `bootsnap-load-path-cache` beside it that releases before 1.5 wrote.
fn load_path_caches(root: &Path, cache_dir_env: Option<&OsStr>) -> Vec<PathBuf> {
    let mut dirs = vec![root.join("tmp").join("cache")];
    if let Some(dir) = cache_dir_env.filter(|dir| !dir.is_empty()) {
        // `join` keeps an absolute directory as it is.
        let dir = root.join(dir);
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs.into_iter()
        .flat_map(|dir| {
            [
                dir.join("bootsnap").join("load-path-cache"),
                dir.join("bootsnap-load-path-cache"),
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(bootsnap: Option<&str>) -> String {
        let mut specs = String::from("    multi_json (1.15.0)\n");
        let mut deps = String::from("  multi_json (= 1.15.0)\n");
        if let Some(version) = bootsnap {
            specs = format!("    bootsnap ({version})\n      msgpack (~> 1.2)\n{specs}");
            specs.push_str("    msgpack (1.7.2)\n");
            deps = format!("  bootsnap (= {version})\n{deps}");
        }
        format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}\nPLATFORMS\n  ruby\n\n\
             DEPENDENCIES\n{deps}\nBUNDLED WITH\n   2.5.22\n"
        )
    }

    /// A project with a `Gemfile`, the lock (when given) and a load path
    /// cache where `bootsnap/setup` puts it. Returns the cache file.
    fn project(root: &Path, lock_text: Option<&str>) -> PathBuf {
        std::fs::write(root.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();
        if let Some(text) = lock_text {
            std::fs::write(root.join("Gemfile.lock"), text).unwrap();
        }
        let dir = root.join("tmp").join("cache").join("bootsnap");
        std::fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("load-path-cache");
        std::fs::write(&cache, b"stale").unwrap();
        // The compiled-code cache goes by each file's mtime and size, and
        // stays.
        std::fs::create_dir_all(dir.join("compile-cache-iseq")).unwrap();
        cache
    }

    #[test]
    fn only_a_gem_write_of_a_new_file_counts() {
        let files: HashMap<String, PatchFileInfo> = [("lib/a.rb", "aa"), ("lib/a/guard.rb", "")]
            .into_iter()
            .map(|(key, before)| {
                (
                    key.to_string(),
                    PatchFileInfo {
                        before_hash: before.to_string(),
                        after_hash: "bb".to_string(),
                        mode: None,
                    },
                )
            })
            .collect();
        let both = ["lib/a.rb".to_string(), "lib/a/guard.rb".to_string()];
        assert!(adds_a_gem_file("pkg:gem/a@1.0.0", &files, &both));
        assert!(adds_a_gem_file(
            "pkg:gem/a@1.0.0?platform=ruby",
            &files,
            &both[1..]
        ));
        // The changed file alone, a run that wrote nothing, another
        // ecosystem.
        assert!(!adds_a_gem_file("pkg:gem/a@1.0.0", &files, &both[..1]));
        assert!(!adds_a_gem_file("pkg:gem/a@1.0.0", &files, &[]));
        assert!(!adds_a_gem_file("pkg:npm/a@1.0.0", &files, &both));
    }

    #[test]
    fn safe_from_1_17_1() {
        for version in ["1.9.4", "1.16.0", "1.17.0", "1.17", "0.9", "1.17.0.rc1"] {
            assert!(!is_safe(version), "{version}");
        }
        for version in ["1.17.1", "1.18.0", "1.26.2", "2.0.0", "1.18.0.rc1", "2"] {
            assert!(is_safe(version), "{version}");
        }
        // Not a version this can order: not known to be safe.
        assert!(!is_safe("main"));
    }

    #[tokio::test]
    async fn removes_the_cache_of_an_old_bootsnap_and_says_so() {
        for version in ["1.9.4", "1.16.0", "1.17.0"] {
            let tmp = tempfile::tempdir().unwrap();
            let cache = project(tmp.path(), Some(&lock(Some(version))));
            let (code, detail) = clear_stale_load_path_cache_with_env(tmp.path(), None)
                .await
                .expect("a warning");
            assert_eq!(code, STALE_CACHE_CODE);
            assert!(!cache.exists(), "{version}: the stale cache is removed");
            assert!(
                cache.parent().unwrap().join("compile-cache-iseq").is_dir(),
                "the compiled-code cache stays"
            );
            assert!(detail.contains(&format!("bootsnap {version}")), "{detail}");
            assert!(
                detail.contains(&format!("Removed {}", cache.display())),
                "{detail}"
            );
            assert!(detail.contains("1.17.1 or later"), "{detail}");
        }
    }

    /// No cache in the project: the copies elsewhere (a CI cache, another
    /// host) are still named.
    #[tokio::test]
    async fn an_old_bootsnap_with_no_cache_here_still_warns() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = project(tmp.path(), Some(&lock(Some("1.16.0"))));
        std::fs::remove_file(&cache).unwrap();
        let (_, detail) = clear_stale_load_path_cache_with_env(tmp.path(), None)
            .await
            .expect("a warning");
        assert!(!detail.contains("Removed"), "{detail}");
        assert!(detail.contains("Delete any other copy"), "{detail}");
    }

    #[tokio::test]
    async fn a_bootsnap_that_falls_back_keeps_its_cache() {
        for locked in [Some("1.17.1"), Some("1.26.2"), None] {
            let tmp = tempfile::tempdir().unwrap();
            let cache = project(tmp.path(), Some(&lock(locked)));
            assert_eq!(
                clear_stale_load_path_cache_with_env(tmp.path(), None).await,
                None,
                "{locked:?}"
            );
            assert!(cache.exists(), "{locked:?}: the cache is left alone");
        }
    }

    /// No lock to read the version from: a cache that is there is removed,
    /// and a project without one hears nothing.
    #[tokio::test]
    async fn without_a_lock_the_cache_decides() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = project(tmp.path(), None);
        let (_, detail) = clear_stale_load_path_cache_with_env(tmp.path(), None)
            .await
            .expect("a warning");
        assert!(!cache.exists());
        assert!(detail.contains("Removed"), "{detail}");
        assert_eq!(
            clear_stale_load_path_cache_with_env(tmp.path(), None).await,
            None,
            "nothing left to remove"
        );
    }

    #[tokio::test]
    async fn finds_the_cache_under_bootsnap_cache_dir_and_the_old_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let default = project(tmp.path(), Some(&lock(Some("1.4.9"))));
        let old_layout = tmp.path().join("tmp/cache/bootsnap-load-path-cache");
        std::fs::write(&old_layout, b"stale").unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let moved = elsewhere.path().join("bootsnap").join("load-path-cache");
        std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
        std::fs::write(&moved, b"stale").unwrap();

        let (_, detail) =
            clear_stale_load_path_cache_with_env(tmp.path(), Some(elsewhere.path().as_os_str()))
                .await
                .expect("a warning");
        for cache in [&default, &old_layout, &moved] {
            assert!(!cache.exists(), "{} is removed", cache.display());
            assert!(detail.contains(&cache.display().to_string()), "{detail}");
        }
    }

    /// A directory under the cache's name is not bootsnap's file.
    #[tokio::test]
    async fn a_directory_under_the_cache_name_is_left() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = project(tmp.path(), Some(&lock(Some("1.16.0"))));
        std::fs::remove_file(&cache).unwrap();
        std::fs::create_dir(&cache).unwrap();
        let (_, detail) = clear_stale_load_path_cache_with_env(tmp.path(), None)
            .await
            .expect("a warning");
        assert!(cache.is_dir());
        assert!(!detail.contains("Removed"), "{detail}");
    }
}
