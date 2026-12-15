//! bootsnap's load path cache after an in-place gem patch that adds a file
//! (#2553), or a hosted refresh that replaces an installed gem with a
//! patched build that holds one (#2605).
//!
//! bootsnap keeps a list of the files of every load path directory in
//! `<cache dir>/bootsnap/load-path-cache`. A directory under a gem home is
//! "stable" to it: listed once and never looked at again, because an
//! installed gem does not change. Agent mode changes one in place, and the
//! hosted refresh replaces one in the same directory. When a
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

/// A file a gem patch adds, which the installed gem holds now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedFile {
    pub path: PathBuf,
    /// Written by this run. Otherwise an earlier run put it there.
    pub written: bool,
}

/// The files the gem record `purl` adds to its copy at `pkg_path` (the
/// entries of `files` with no `beforeHash`) among `written`, the keys this
/// run wrote, and `already_patched`, the keys it found holding the patch.
/// Only an added file leaves bootsnap's list of the gem's files short; a
/// changed file is found by its path as before. Empty for any other
/// ecosystem.
pub fn added_gem_files<'a>(
    purl: &str,
    pkg_path: &Path,
    files: &HashMap<String, PatchFileInfo>,
    written: &[String],
    already_patched: impl IntoIterator<Item = &'a str>,
) -> Vec<AddedFile> {
    if Ecosystem::from_purl(purl) != Some(Ecosystem::Gem) {
        return Vec::new();
    }
    let adds = |key: &str| files.get(key).is_some_and(|f| f.before_hash.is_empty());
    let file = |key: &str, written| AddedFile {
        // As the apply resolves a key: without the `package/` prefix the
        // patch service writes.
        path: pkg_path.join(crate::patch::apply::normalize_file_path(key)),
        written,
    };
    written
        .iter()
        .filter(|key| adds(key))
        .map(|key| file(key, true))
        .chain(
            already_patched
                .into_iter()
                .filter(|key| adds(key))
                .map(|key| file(key, false)),
        )
        .collect()
}

/// With `added`, the files gem patches added to installed gems: remove the
/// bootsnap load path cache of the project at `root` when it is from before
/// one of them and the project's bootsnap is one that fails over such a
/// cache, and return the run warning `(code, detail)` that says so.
///
/// A cache is from before a file this run wrote, and from before a file an
/// earlier run added that is newer than the cache (a cache a CI job
/// restored, a patch applied by a release that left the cache). bootsnap
/// lists a gem directory once, so a cache it wrote before the file never
/// gains it.
///
/// `None` when `added` is empty; when the lock bundler loads holds bootsnap
/// 1.17.1 or later, or no bootsnap; and when there is nothing to say: no
/// cache was removed and either no file was written by this run or the
/// bootsnap release is not known.
pub async fn clear_stale_load_path_cache(
    root: &Path,
    added: &[AddedFile],
) -> Option<(&'static str, String)> {
    let cache_dir = std::env::var_os("BOOTSNAP_CACHE_DIR");
    clear_stale_load_path_cache_with_env(root, added, cache_dir.as_deref()).await
}

/// [`clear_stale_load_path_cache`] with `BOOTSNAP_CACHE_DIR` passed
/// explicitly (hermetic tests).
pub(crate) async fn clear_stale_load_path_cache_with_env(
    root: &Path,
    added: &[AddedFile],
    cache_dir_env: Option<&OsStr>,
) -> Option<(&'static str, String)> {
    if added.is_empty() {
        return None;
    }
    let locked = locked_bootsnap(root).await;
    let version = match &locked {
        Locked::Version(version) if is_safe(version) => return None,
        Locked::Version(version) => Some(version.as_str()),
        Locked::Absent => return None,
        Locked::Unknown => None,
    };

    let wrote = added.iter().any(|file| file.written);
    // The newest file an earlier run added.
    let mut newest_held = None;
    for file in added.iter().filter(|file| !file.written) {
        let modified = tokio::fs::metadata(&file.path)
            .await
            .and_then(|m| m.modified())
            .ok();
        newest_held = newest_held.max(modified);
    }

    let mut removed = Vec::new();
    let mut failed = Vec::new();
    for path in load_path_caches(root, cache_dir_env) {
        // bootsnap writes a regular file. Anything else is not its cache.
        let Some(meta) = tokio::fs::symlink_metadata(&path)
            .await
            .ok()
            .filter(|m| m.is_file())
        else {
            continue;
        };
        let stale = wrote
            || newest_held
                .zip(meta.modified().ok())
                .is_some_and(|(file, cache)| file > cache);
        if !stale {
            continue;
        }
        match tokio::fs::remove_file(&path).await {
            Ok(()) => removed.push(path.display().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failed.push(format!("{} ({e})", path.display())),
        }
    }
    // A cache elsewhere is worth naming only for a file this run wrote
    // into a project whose bootsnap is known to fail over one.
    let elsewhere = wrote && version.is_some();
    if removed.is_empty() && failed.is_empty() && !elsewhere {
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
    /// No lock socket-patch reads, or one that lists no gem.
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
    // Every source section: a bootsnap taken from git or a path is loaded
    // all the same.
    let specs = crate::formats::gem::listed_specs(&text);
    if specs.is_empty() {
        // Not a lock this can read anything from (empty, cut short).
        return Locked::Unknown;
    }
    // A lock holds one release of a gem; were it to list two, the older
    // decides.
    specs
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
    use std::time::{Duration, SystemTime};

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

    /// A lock that takes bootsnap from a git source.
    fn git_lock(version: &str) -> String {
        format!(
            "GIT\n  remote: https://github.com/Shopify/bootsnap.git\n  revision: \
             0123456789abcdef0123456789abcdef01234567\n  tag: v{version}\n  specs:\n    \
             bootsnap ({version})\n      msgpack (~> 1.2)\n\n{}",
            lock(None).replace("DEPENDENCIES\n", "DEPENDENCIES\n  bootsnap!\n")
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

    /// A file this run wrote. Its path is never read.
    fn written() -> Vec<AddedFile> {
        vec![AddedFile {
            path: PathBuf::from("lib/a/guard.rb"),
            written: true,
        }]
    }

    /// A file on disk that an earlier run added, last modified `age` ago.
    fn held(root: &Path, age: Duration) -> Vec<AddedFile> {
        let path = root.join("guard.rb");
        std::fs::write(&path, b"# added").unwrap();
        set_age(&path, age);
        vec![AddedFile {
            path,
            written: false,
        }]
    }

    fn set_age(path: &Path, age: Duration) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::now() - age)
            .unwrap();
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn only_a_new_file_of_a_gem_counts() {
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
        let dir = Path::new("gems/a-1.0.0");
        let guard = |written| AddedFile {
            path: dir.join("lib/a/guard.rb"),
            written,
        };
        assert_eq!(
            added_gem_files("pkg:gem/a@1.0.0", dir, &files, &both, []),
            [guard(true)]
        );
        assert_eq!(
            added_gem_files(
                "pkg:gem/a@1.0.0?platform=ruby",
                dir,
                &files,
                &[],
                ["lib/a.rb", "lib/a/guard.rb"]
            ),
            [guard(false)]
        );
        // A key as the patch service writes it names the same file.
        let prefixed: HashMap<String, PatchFileInfo> = files
            .iter()
            .map(|(key, info)| (format!("package/{key}"), info.clone()))
            .collect();
        assert_eq!(
            added_gem_files(
                "pkg:gem/a@1.0.0",
                dir,
                &prefixed,
                &["package/lib/a/guard.rb".to_string()],
                ["package/lib/a/guard.rb"]
            ),
            [guard(true), guard(false)]
        );
        // The changed file alone, a run that met nothing, another
        // ecosystem.
        assert!(
            added_gem_files("pkg:gem/a@1.0.0", dir, &files, &both[..1], ["lib/a.rb"]).is_empty()
        );
        assert!(added_gem_files("pkg:gem/a@1.0.0", dir, &files, &[], []).is_empty());
        assert!(added_gem_files("pkg:npm/a@1.0.0", dir, &files, &both, []).is_empty());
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
        for lock_text in [
            lock(Some("1.9.4")),
            lock(Some("1.16.0")),
            lock(Some("1.17.0")),
            git_lock("1.16.0"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let cache = project(tmp.path(), Some(&lock_text));
            let (code, detail) = clear_stale_load_path_cache_with_env(tmp.path(), &written(), None)
                .await
                .expect("a warning");
            assert_eq!(code, STALE_CACHE_CODE);
            assert!(!cache.exists(), "the stale cache is removed:\n{lock_text}");
            assert!(
                cache.parent().unwrap().join("compile-cache-iseq").is_dir(),
                "the compiled-code cache stays"
            );
            assert!(detail.contains("the project's bootsnap 1."), "{detail}");
            assert!(
                detail.contains(&format!("Removed {}", cache.display())),
                "{detail}"
            );
            assert!(detail.contains("1.17.1 or later"), "{detail}");
        }
    }

    /// No cache in the project: the copies elsewhere (a CI cache, another
    /// host) are still named for a file this run wrote.
    #[tokio::test]
    async fn an_old_bootsnap_with_no_cache_here_still_warns_of_a_write() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = project(tmp.path(), Some(&lock(Some("1.16.0"))));
        std::fs::remove_file(&cache).unwrap();
        let (_, detail) = clear_stale_load_path_cache_with_env(tmp.path(), &written(), None)
            .await
            .expect("a warning");
        assert!(!detail.contains("Removed"), "{detail}");
        assert!(detail.contains("Delete any other copy"), "{detail}");
        // A run that wrote nothing has nothing to say there.
        let held = held(tmp.path(), HOUR);
        assert_eq!(
            clear_stale_load_path_cache_with_env(tmp.path(), &held, None).await,
            None
        );
    }

    /// A file an earlier run added: a cache older than it is from before
    /// the patch (a CI job restored it, an older release left it), and one
    /// bootsnap wrote since lists the file.
    #[tokio::test]
    async fn a_file_added_earlier_decides_by_the_age_of_the_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = project(tmp.path(), Some(&lock(Some("1.16.0"))));
        let held = held(tmp.path(), HOUR);

        set_age(&cache, HOUR / 2);
        assert_eq!(
            clear_stale_load_path_cache_with_env(tmp.path(), &held, None).await,
            None,
            "a cache written after the file is kept"
        );
        assert!(cache.exists());

        set_age(&cache, HOUR * 2);
        let (_, detail) = clear_stale_load_path_cache_with_env(tmp.path(), &held, None)
            .await
            .expect("a warning");
        assert!(!cache.exists(), "a cache from before the file is removed");
        assert!(detail.contains("Removed"), "{detail}");
    }

    #[tokio::test]
    async fn a_bootsnap_that_falls_back_keeps_its_cache() {
        for lock_text in [
            lock(Some("1.17.1")),
            lock(Some("1.26.2")),
            git_lock("1.18.0"),
            lock(None),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let cache = project(tmp.path(), Some(&lock_text));
            assert_eq!(
                clear_stale_load_path_cache_with_env(tmp.path(), &written(), None).await,
                None,
                "{lock_text}"
            );
            assert!(cache.exists(), "the cache is left alone:\n{lock_text}");
        }
    }

    #[tokio::test]
    async fn no_added_file_touches_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = project(tmp.path(), Some(&lock(Some("1.16.0"))));
        assert_eq!(
            clear_stale_load_path_cache_with_env(tmp.path(), &[], None).await,
            None
        );
        assert!(cache.exists());
    }

    /// No lock to read the release from, or one that lists nothing: a
    /// cache that is there is removed, and a project without one hears
    /// nothing.
    #[tokio::test]
    async fn without_a_readable_lock_the_cache_decides() {
        for lock_text in [
            None,
            Some(""),
            Some("GEM\n  remote: https://rubygems.org/\n"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let cache = project(tmp.path(), lock_text);
            let (_, detail) = clear_stale_load_path_cache_with_env(tmp.path(), &written(), None)
                .await
                .expect("a warning");
            assert!(!cache.exists(), "{lock_text:?}");
            assert!(detail.contains("Removed"), "{detail}");
            assert!(!detail.contains("the project's bootsnap"), "{detail}");
            assert_eq!(
                clear_stale_load_path_cache_with_env(tmp.path(), &written(), None).await,
                None,
                "nothing left to remove"
            );
        }
    }

    #[tokio::test]
    async fn finds_the_cache_under_bootsnap_cache_dir_and_the_old_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let default = project(tmp.path(), Some(&lock(Some("1.4.9"))));
        let old_layout = tmp
            .path()
            .join("tmp")
            .join("cache")
            .join("bootsnap-load-path-cache");
        std::fs::write(&old_layout, b"stale").unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let moved = elsewhere.path().join("bootsnap").join("load-path-cache");
        std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
        std::fs::write(&moved, b"stale").unwrap();

        let (_, detail) = clear_stale_load_path_cache_with_env(
            tmp.path(),
            &written(),
            Some(elsewhere.path().as_os_str()),
        )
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
        let (_, detail) = clear_stale_load_path_cache_with_env(tmp.path(), &written(), None)
            .await
            .expect("a warning");
        assert!(cache.is_dir());
        assert!(!detail.contains("Removed"), "{detail}");
    }
}
