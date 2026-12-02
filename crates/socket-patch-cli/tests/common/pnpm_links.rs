//! An independent reading of which entries of a pnpm virtual store an
//! install can load (#2353), for the real-pnpm suites to hold `vex`
//! against. It shares no code with the crates under test: its own walk of
//! the tree and its own reading of every link. Reached as
//! `common::pnpm_links`, or on its own with
//! `#[path = "common/pnpm_links.rs"] mod pnpm_links;`.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The entry of `store` that the real path `path` lies in: the name of
/// the store's child directory that holds it, unless that child is hidden
/// or the hoist directory `node_modules`.
fn entry_of(store: &Path, path: &Path) -> Option<String> {
    let name = path.strip_prefix(store).ok()?.components().next()?;
    let name = name.as_os_str().to_str()?;
    let is_entry = !name.starts_with('.')
        && name != "node_modules"
        && std::fs::symlink_metadata(store.join(name)).is_ok_and(|meta| meta.is_dir());
    is_entry.then(|| name.to_string())
}

/// Every symbolic link below `tree` with the real path it resolves to,
/// found by listing every real directory, whatever its name. A link whose
/// target is not there is left out.
fn links_below(tree: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut links = Vec::new();
    let mut dirs = vec![tree.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for child in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{dir:?}: {e}")) {
            let child = child.unwrap();
            let kind = child.file_type().unwrap();
            if kind.is_dir() {
                dirs.push(child.path());
            } else if kind.is_symlink() {
                if let Ok(target) = std::fs::canonicalize(child.path()) {
                    links.push((child.path(), target));
                }
            }
        }
    }
    links
}

/// The entries of the virtual store `store` that a path which starts
/// below `tree`, or below what a link leads to outside it, and outside
/// the store's entries leads into: each entry that a link outside the
/// entries resolves into, each entry that a link inside one of those
/// resolves into, and so on.
pub fn reachable_store_entries(tree: &Path, store: &Path) -> BTreeSet<String> {
    let tree = std::fs::canonicalize(tree).unwrap();
    let store = std::fs::canonicalize(store).unwrap();
    // Node loads what a link leads to from where it really is: every
    // directory a link leads to outside the trees read so far is read as
    // well, and so is the `node_modules` of each directory above it.
    let stop = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let mut trees = vec![tree];
    let mut links = Vec::new();
    let mut next = 0;
    while next < trees.len() {
        let found = links_below(&trees[next]);
        next += 1;
        for (_, target) in &found {
            let read = |path: &Path| trees.iter().any(|tree| path.starts_with(tree));
            if target.starts_with(&store) || read(target) {
                continue;
            }
            // Only a directory is followed, and nothing at the temp dir
            // or above it is read: the tests build below it.
            if !target.is_dir() {
                continue;
            }
            let mut open: Vec<PathBuf> = vec![target.clone()];
            for above in target.ancestors().skip(1) {
                if stop.starts_with(above) {
                    break;
                }
                if let Ok(modules) = std::fs::canonicalize(above.join("node_modules")) {
                    if modules.is_dir() && !modules.starts_with(&store) {
                        open.push(modules);
                    }
                }
            }
            for dir in open {
                if !trees.iter().any(|tree| dir.starts_with(tree)) {
                    trees.push(dir);
                }
            }
        }
        links.extend(found);
    }
    let mut reachable = BTreeSet::new();
    loop {
        let before = reachable.len();
        for (link, target) in &links {
            let Some(to) = entry_of(&store, target) else {
                continue;
            };
            let from_reachable =
                entry_of(&store, link).is_none_or(|from| reachable.contains(&from));
            if from_reachable {
                reachable.insert(to);
            }
        }
        if reachable.len() == before {
            return reachable;
        }
    }
}

/// The regular files below `tree` that spell out the directory of one of
/// the entries `entries` of the virtual store `store` (`<entry>/`), read
/// in every real directory but `.git` and those entries themselves. pnpm
/// writes such a path into the launcher of a package's command
/// (`node_modules/.bin`), where no link shows it.
pub fn files_naming_store_entries(
    tree: &Path,
    store: &Path,
    entries: &BTreeSet<String>,
) -> Vec<PathBuf> {
    let tree = std::fs::canonicalize(tree).unwrap();
    let store = std::fs::canonicalize(store).unwrap();
    let needles: Vec<Vec<u8>> = entries
        .iter()
        .map(|entry| format!("{entry}/").into_bytes())
        .collect();
    let mut naming = Vec::new();
    let mut dirs = vec![tree.clone()];
    while let Some(dir) = dirs.pop() {
        for child in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{dir:?}: {e}")) {
            let child = child.unwrap();
            let kind = child.file_type().unwrap();
            let path = child.path();
            if kind.is_dir() {
                let skipped = path == tree.join(".git")
                    || entries.iter().any(|entry| path == store.join(entry));
                if !skipped {
                    dirs.push(path);
                }
            } else if kind.is_file() {
                let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
                let names = |needle: &Vec<u8>| {
                    bytes
                        .windows(needle.len())
                        .any(|window| window == needle.as_slice())
                };
                if needles.iter().any(names) {
                    naming.push(path);
                }
            }
        }
    }
    naming.sort();
    naming
}

/// The entries of the virtual store `store` that hold the package `name`
/// as a real directory whose `file` satisfies `holds`.
pub fn store_entries_holding(
    store: &Path,
    name: &str,
    file: &str,
    holds: impl Fn(&[u8]) -> bool,
) -> BTreeSet<String> {
    let store = std::fs::canonicalize(store).unwrap();
    let mut entries = BTreeSet::new();
    for child in std::fs::read_dir(&store).unwrap() {
        let child = child.unwrap();
        let Some(entry) = entry_of(&store, &child.path()) else {
            continue;
        };
        let package = child.path().join("node_modules").join(name);
        let real = std::fs::symlink_metadata(&package).is_ok_and(|meta| meta.is_dir());
        if real && std::fs::read(package.join(file)).is_ok_and(|bytes| holds(&bytes)) {
            entries.insert(entry);
        }
    }
    entries
}
