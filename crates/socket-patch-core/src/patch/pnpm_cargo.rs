//! Agent patches for pnpm's Cargo directory source. The source entries
//! are links to immutable store slots shared across workspaces. Patch a
//! fresh copy (including its checksum file) and publish it as a link only
//! after every edit succeeds. pnpm can replace the link on the next install.

use crate::formats::{
    cargo::{is_crates_io_source, CargoLock},
    pnpm::cargo::is_directory,
};
use crate::utils::containment::ensure_unlinked;
use crate::utils::fs::{read_regular_to_string_sync, run_blocking};
use std::io;
use std::path::{Path, PathBuf};
use std::{fs, io::Error};
use tempfile::TempDir;

const PREFIX: &str = ".socket-patch-";
const CHECKSUM: &str = ".cargo-checksum.json";

pub(super) fn is_entry(key: &str, path: &Path) -> bool {
    path.parent().is_some_and(is_directory)
        && crate::crawlers::Ecosystem::from_purl(key) == Some(crate::crawlers::Ecosystem::Cargo)
}

/// A ledger-only restore can encounter either a project copy or pnpm's
/// original slot. Verify the same paths as rollback, which checks the
/// link again and pins its destination before writing anything.
pub(crate) async fn verified_recorded_link(key: &str, link: &Path) -> io::Result<bool> {
    if !is_entry(key, link) {
        return Ok(false);
    }
    Stage::for_rollback(key, link).await?;
    Ok(true)
}

/// Match the real store, including a direct reference to a slot with no
/// project link. Such a path must never reach the in-place write engine.
pub(super) fn is_slot(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|f| f.to_str())
        .is_some_and(crate::utils::digest::is_hex64_lower)
        && dir.ancestors().nth(3).is_some_and(|p| {
            p.ends_with("crates")
                && p.parent()
                    .and_then(Path::file_name)
                    .and_then(|n| n.to_str())
                    .is_some_and(super::shared_store::is_pnpm_store_version_dir)
        })
}

/// A private copy is reached only through a link to a sibling of
/// crates-io, with no links between that sibling and the crate.
fn private_dir(link: &Path, target: &Path) -> io::Result<Option<PathBuf>> {
    let crates = link.parent().and_then(Path::parent).ok_or_else(bad_entry)?;
    // Junctions store absolute paths. Accept only the same sibling
    // layout as a relative link, including the exact checkout root.
    #[cfg(windows)]
    let relative;
    #[cfg(windows)]
    let target = if target.is_absolute() {
        use crate::utils::pnpm_workspace::without_verbatim_prefix;
        let base = without_verbatim_prefix(crates.canonicalize()?);
        let absolute = without_verbatim_prefix(target.to_owned());
        let Ok(suffix) = absolute.strip_prefix(&base) else {
            return Ok(None);
        };
        relative = Path::new("..").join(suffix);
        relative.as_path()
    } else {
        target
    };
    let Some(dir) = target
        .strip_prefix("..")
        .ok()
        .and_then(|p| p.parent())
        .filter(|p| p.components().count() == 1)
        .filter(|p| p.to_str().is_some_and(|s| s.starts_with(PREFIX)))
    else {
        return Ok(None);
    };
    if target != Path::new("..").join(dir).join("source") {
        return Ok(None);
    }
    let private = crates.join(dir);
    ensure_unlinked(crates, &private.join("source"), "patch pnpm crate")?;
    // The original link is also the ownership marker. It may dangle
    // when the pnpm store has been pruned.
    let original = fs::read_link(private.join("original"))?;
    if !is_slot(&original) || !dir.to_string_lossy().starts_with(&copy_prefix(&original)?) {
        return Err(bad_entry());
    }
    Ok(Some(private))
}

/// An arbitrary link below the managed source is never an in-place
/// write target, even if its destination does not resemble a pnpm store.
pub(super) fn is_private(link: &Path) -> bool {
    check_parent(link).is_ok()
        && fs::read_link(link)
            .and_then(|target| private_dir(link, &target))
            .is_ok_and(|dir| dir.is_some())
}

fn bad_entry() -> Error {
    Error::other("expected a pnpm crate link matching Cargo.lock. Run pnpm install or use --mode vendored --ecosystems cargo")
}

fn check_parent(link: &Path) -> io::Result<&Path> {
    let root = link.ancestors().nth(4).ok_or_else(bad_entry)?;
    let directory = link.parent().ok_or_else(bad_entry)?;
    ensure_unlinked(root, directory, "patch pnpm crate")?;
    Ok(root)
}

fn copy_prefix(slot: &Path) -> io::Result<String> {
    let checksum = slot
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| crate::utils::digest::is_hex64_lower(s))
        .ok_or_else(bad_entry)?;
    Ok(format!("{PREFIX}{}-", &checksum[..16]))
}

fn checked_slot(
    lock_root: Option<&Path>,
    link: &Path,
    key: &str,
    slot: &Path,
    source: &Path,
) -> io::Result<()> {
    let (name, version) = crate::utils::purl::parse_cargo_purl(key).ok_or_else(bad_entry)?;
    let checksum = slot
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(bad_entry)?;
    if !is_slot(slot) || !super::path_safety::is_safe_name_version(&name, &version) {
        return Err(bad_entry());
    }
    let sidecar: serde_json::Value =
        serde_json::from_str(&read_regular_to_string_sync(&source.join(CHECKSUM))?)?;
    if sidecar["package"].as_str() != Some(checksum) || !sidecar["files"].is_object() {
        return Err(bad_entry());
    }
    // The PURL can use the canonical name. Both paths must use the same
    // published spelling, even while undoing a vendored takeover.
    let published = link
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_suffix(&format!("-{version}")))
        .filter(|s| super::path_safety::is_safe_name_version(s, &version))
        .filter(|s| crate::utils::purl::cargo_names_match(s, &name))
        .ok_or_else(bad_entry)?;
    if !slot.ends_with(Path::new(published).join(version.as_ref()).join(checksum)) {
        return Err(bad_entry());
    }
    // During rollback Cargo.lock can still select a vendored path. The
    // rollback engine verifies the recorded file hashes on the private
    // copy, and only relinks after Cargo.lock contains the registry slot.
    let Some(root) = lock_root else { return Ok(()) };
    let lock = read_regular_to_string_sync(&root.join("Cargo.lock"))?;
    let lock = CargoLock::parse(&lock).map_err(Error::other)?;
    if !lock.packages().iter().any(|p| {
        p.name == published
            && p.version == version
            && p.source.as_deref().is_some_and(is_crates_io_source)
            && p.replace.is_none()
            && p.checksum.as_deref() == Some(checksum)
    }) {
        return Err(bad_entry());
    }
    Ok(())
}

pub(super) struct Stage {
    // Only the first apply owns a temporary directory to publish.
    directory: Option<TempDir>,
    pub(super) source: PathBuf,
    link: PathBuf,
    original: PathBuf,
}

impl Stage {
    // Always write through the verified private path. Even an existing
    // private copy can be detached by a concurrent pnpm install between
    // the shared-store check and the first file rename.
    fn current(key: &str, link: PathBuf, require_lock: bool) -> io::Result<Self> {
        let root = require_lock.then_some(check_parent(&link)?);
        let original = fs::read_link(&link)?;
        let source = if let Some(dir) = private_dir(&link, &original)? {
            let slot = fs::read_link(dir.join("original"))?;
            let source = dir.join("source");
            checked_slot(root, &link, key, &slot, &source)?;
            source
        } else {
            let slot = link.canonicalize()?;
            checked_slot(root, &link, key, &slot, &slot)?;
            slot
        };
        Ok(Self {
            directory: None,
            source,
            link,
            original,
        })
    }

    // A pristine store slot must remain visible to rollback's shared-store
    // check. It may verify the original bytes but must never refresh a
    // checksum there or allocate a new copy.
    pub(super) async fn for_rollback(key: &str, link: &Path) -> io::Result<Self> {
        let key = key.to_owned();
        let link = link.to_path_buf();
        run_blocking(move || Self::current(&key, link, false)).await
    }

    pub(super) async fn prepare(key: &str, link: &Path, dry_run: bool) -> io::Result<Option<Self>> {
        let key = key.to_owned();
        let link = link.to_path_buf();
        run_blocking(move || {
            let mut stage = Self::current(&key, link, true)?;
            let slot = &stage.source;
            if !is_slot(slot) {
                return Ok((!dry_run).then_some(stage));
            }
            // The copy helper skips links and special files. Refuse a
            // crate it could not reproduce, including linked subtrees.
            for entry in crate::utils::fs::walk_dir(slot) {
                let kind = entry.map_err(Error::other)?.file_type();
                if !kind.is_dir() && !kind.is_file() {
                    return Err(bad_entry());
                }
            }
            if dry_run {
                return Ok(None);
            }
            let crates = stage
                .link
                .parent()
                .and_then(Path::parent)
                .ok_or_else(bad_entry)?;
            let directory = tempfile::Builder::new()
                .prefix(&copy_prefix(slot)?)
                .tempdir_in(crates)?;
            let source = directory.path().join("source");
            super::copy_tree::copy_tree_blocking(slot, &source, None)?;
            stage.directory = Some(directory);
            stage.source = source;
            Ok(Some(stage))
        })
        .await
    }

    fn identical_copy(&self, dir: &Path) -> Option<PathBuf> {
        let prefix = copy_prefix(&self.original).ok()?;
        let parent = dir.parent()?;
        fs::read_dir(parent).ok()?.flatten().find_map(|entry| {
            let file = entry.file_name();
            if !file.to_str()?.starts_with(&prefix) || entry.path() == dir {
                return None;
            }
            let target = Path::new("..").join(file).join("source");
            let candidate = private_dir(&self.link, &target).ok()??;
            (fs::read_link(candidate.join("original")).ok()? == self.original
                && same_tree(&self.source, &candidate.join("source")).ok()?)
            .then_some(candidate)
        })
    }

    pub(super) async fn publish(mut self) -> io::Result<()> {
        run_blocking(move || {
            let check_live = || {
                check_parent(&self.link)?;
                if fs::read_link(&self.link)? != self.original {
                    return Err(Error::other(
                        "pnpm replaced the Cargo source during patching",
                    ));
                }
                Ok(())
            };
            let Some(directory) = self.directory.take() else {
                return check_live();
            };
            let dir = directory.path();
            // Reinstalling relinks crates to the store. Reuse an identical
            // inactive copy on reapply, leaving any edited ones alone.
            let reusable = self.identical_copy(dir);
            let target = Path::new("..")
                .join(
                    reusable
                        .as_deref()
                        .unwrap_or(dir)
                        .file_name()
                        .ok_or_else(bad_entry)?,
                )
                .join("source");
            // The backup link lives at the same depth as the original,
            // so its target stays correct even when it was relative.
            symlink_dir(&self.original, dir.join("original"))?;
            symlink_dir(&target, dir.join("next"))?;
            check_live()?;
            replace_link(&dir.join("next"), &self.link, &self.original)?;
            if reusable.is_none() {
                let _ = directory.keep();
            }
            Ok(())
        })
        .await
    }
}

#[cfg(unix)]
use std::os::unix::fs::symlink as symlink_dir;
#[cfg(windows)]
fn symlink_dir(target: impl AsRef<Path>, link: impl AsRef<Path>) -> io::Result<()> {
    // pnpm uses junctions on Windows so a normal user can install
    // without the symbolic-link privilege. Resolve relative targets
    // from the link's parent, never the process working directory.
    let link = link.as_ref();
    let target = link
        .parent()
        .ok_or_else(bad_entry)?
        .join(target)
        .canonicalize()?;
    junction::create(target, link)
}

#[cfg(unix)]
fn replace_link(next: &Path, live: &Path, _expected: &Path) -> io::Result<()> {
    fs::rename(next, live)
}

#[cfg(windows)]
fn replace_link(next: &Path, live: &Path, expected: &Path) -> io::Result<()> {
    // Prefer an atomic replace on filesystems supporting FileRenameInfoEx.
    // Older Windows filesystems can rename a junction only to a free name.
    if fs::rename(next, live).is_ok() {
        return Ok(());
    }
    swap_junction(next, live, expected)
}

#[cfg(windows)]
fn swap_junction(next: &Path, live: &Path, expected: &Path) -> io::Result<()> {
    let crates = live.parent().and_then(Path::parent).ok_or_else(bad_entry)?;
    let backup = tempfile::tempdir_in(crates)?;
    let saved = backup.path().join("previous");
    fs::rename(live, &saved)?;
    let publish = || {
        if fs::read_link(&saved)? != expected {
            return Err(Error::other(
                "pnpm replaced the Cargo source during patching",
            ));
        }
        fs::rename(next, live)
    };
    if let Err(err) = publish() {
        // Never destroy a competing install or discard the old link
        // if a filesystem error also prevents putting it back.
        if !fs::symlink_metadata(live).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            || fs::rename(&saved, live).is_err()
        {
            let _ = backup.keep();
            return Err(Error::other(format!(
                "{err}. Previous Cargo link kept at {}",
                saved.display()
            )));
        }
        return Err(err);
    }
    Ok(())
}

/// If the private crate is pristine again, give pnpm its exact link
/// back. If the user has also edited it, or the store was pruned,
/// the rolled-back private copy is already the correct result.
pub(crate) async fn relink_if_pristine(key: &str, link: &Path) {
    let key = key.to_owned();
    let link = link.to_path_buf();
    let _ = run_blocking(move || -> io::Result<()> {
        let root = check_parent(&link)?;
        let target = fs::read_link(&link)?;
        let Some(dir) = private_dir(&link, &target)? else {
            return Ok(());
        };
        let original = dir.join("original");
        let slot = original.canonicalize()?;
        checked_slot(Some(root), &link, &key, &slot, &slot)?;
        let source = dir.join("source");
        if !fs::symlink_metadata(&original)?.file_type().is_symlink()
            || fs::read_dir(&dir)?.count() != 2
            || !same_tree(&source, &slot)?
            || fs::read_link(&link)? != target
        {
            return Ok(());
        }
        replace_link(&original, &link, &target)?;
        fs::remove_dir_all(source)?;
        fs::remove_dir(dir)
    })
    .await;
}

fn same_tree(a: &Path, b: &Path) -> io::Result<bool> {
    use super::file_hash::compute_file_git_sha256_sync as hash;
    let mut count = 0;
    for entry in crate::utils::fs::walk_dir(a) {
        let entry = entry.map_err(Error::other)?;
        let path = entry.path();
        let rel = path.strip_prefix(a).map_err(Error::other)?;
        let other = b.join(rel);
        let kind = entry.file_type();
        let other_kind = fs::symlink_metadata(&other)?.file_type();
        count += 1;
        if kind.is_dir() && other_kind.is_dir() {
            continue;
        }
        if !kind.is_file() || !other_kind.is_file() {
            return Ok(false);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // copy_tree grants the owner write access to a read-only
            // source. Other mode changes belong to the user.
            let original = fs::metadata(&other)?.permissions();
            let expected = original.mode() | if original.readonly() { 0o200 } else { 0 };
            if fs::metadata(path)?.permissions().mode() != expected {
                return Ok(false);
            }
        }
        if rel == Path::new(CHECKSUM) {
            let read = |p: &Path| -> io::Result<serde_json::Value> {
                Ok(serde_json::from_str(&read_regular_to_string_sync(p)?)?)
            };
            if read(path)? != read(&other)? {
                return Ok(false);
            }
        } else if hash(path)? != hash(&other)? {
            return Ok(false);
        }
    }
    Ok(count == crate::utils::fs::walk_dir(b).into_iter().count())
}

#[cfg(test)]
mod tests;
