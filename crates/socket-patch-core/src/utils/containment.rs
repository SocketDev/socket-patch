//! The one containment rule for every write and delete socket-patch makes
//! in a tree it does not fully own.
//!
//! Two questions recur wherever socket-patch touches the disk:
//!
//! * **Is any level of this path a link?** ([`linked_level`]) socket-patch
//!   creates `.socket/` and everything under it itself and never writes a
//!   symlink or junction there. A linked level is therefore never its own:
//!   the target may be another project's `.socket/` (#887), another
//!   project's vendor store (#664) or a file outside the repository that a
//!   committed link points at (a planted `.socket/blobs/<hash>`). Writing
//!   or deleting through it reaches that other tree. Every writer and
//!   deleter of socket-patch state asks this before touching anything.
//! * **Does this directory really live inside the tree it was found in?**
//!   ([`resolves_within`]) An installed package is patched in place, so its
//!   directory must resolve inside the install tree the crawler found it
//!   under. A package directory that is a link out of that tree (a
//!   Composer path repository, a `flit install --symlink` package, a
//!   workspace member) is first-party source or a shared store, and a write
//!   would land there.
//!
//! Levels at or above `root` (the project path itself, `/tmp ->
//! /private/tmp`, a symlinked home directory) are the user's business and
//! are never checked.

use std::path::{Path, PathBuf};

/// The outermost level of `path` strictly below `root` that is a symlink or
/// a Windows junction (lstat), or `None`. `path` itself counts as a level;
/// `root` and its ancestors do not. A level that does not exist (yet) is
/// not a link, so a tree the caller is about to create passes. When `path`
/// is not below `root`, only `path` itself is checked. A level that cannot
/// be probed (EACCES, ENOTDIR) is reported as no link; callers that must
/// fail closed on it use [`try_linked_level`].
pub fn linked_level(root: &Path, path: &Path) -> Option<PathBuf> {
    try_linked_level(root, path).ok().flatten()
}

/// [`linked_level`], but an lstat error other than `NotFound` on a level
/// (EACCES, ENOTDIR) is returned instead of being read as "not a link".
/// Levels are probed outermost first; a missing level ends the walk (nothing
/// below it can exist).
pub fn try_linked_level(root: &Path, path: &Path) -> std::io::Result<Option<PathBuf>> {
    let levels: Vec<&Path> = if path.starts_with(root) && path != root {
        path.ancestors().take_while(|a| *a != root).collect()
    } else {
        vec![path]
    };
    for level in levels.into_iter().rev() {
        match std::fs::symlink_metadata(level) {
            Ok(meta) if meta.file_type().is_symlink() => return Ok(Some(level.to_path_buf())),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Whether `path` is itself a symlink or a Windows junction (lstat; a
/// missing or unreadable path is not). Callers that are about to follow,
/// empty or delete the entry must fail closed on a path that cannot be
/// probed, and use [`try_entry_type`].
pub fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// What is at `path` itself (lstat: a link there is not followed), or
/// `Ok(None)` when nothing is. An lstat error other than `NotFound`
/// (EACCES, ENOTDIR, an I/O error) is returned, naming the path, instead
/// of being read as "nothing there" or "not a link": an entry that cannot
/// be probed may be a planted link, and whatever is done next by path
/// (create, empty, delete) would then land in its target.
pub fn try_entry_type(path: &Path) -> std::io::Result<Option<std::fs::FileType>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(std::io::Error::new(
            e.kind(),
            format!("{} could not be checked ({e})", path.display()),
        )),
    }
}

/// `Err` unless `path` is a real directory or not there at all: the check
/// before a directory is created, emptied or deleted by path (a stage dir
/// inside a gem home that the repository being scanned may have laid out).
/// A link or a file there is refused, and so is an entry that cannot be
/// probed ([`try_entry_type`]). The error names the path and says which.
pub fn ensure_dir_or_absent(path: &Path) -> std::io::Result<()> {
    match try_entry_type(path)? {
        None => Ok(()),
        Some(kind) if kind.is_dir() => Ok(()),
        Some(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a directory", path.display()),
        )),
    }
}

/// The refusal for writing or deleting `what` through the linked `link`.
fn linked_level_refusal(action: &str, what: &Path, link: &Path) -> std::io::Error {
    std::io::Error::other(format!(
        "refusing to {action} {}: {} {LINKED_LEVEL_MARKER}, and its target is not \
         socket-patch's to change",
        what.display(),
        link.display()
    ))
}

/// The substring every linked-level refusal carries.
pub const LINKED_LEVEL_MARKER: &str = "is a symlink";

/// Err with a refusal carrying [`LINKED_LEVEL_MARKER`] when any level of `path` below `root`
/// is a link, before the caller writes or deletes anything.
pub fn ensure_unlinked(root: &Path, path: &Path, action: &str) -> std::io::Result<()> {
    match linked_level(root, path) {
        Some(link) => Err(linked_level_refusal(action, path, &link)),
        None => Ok(()),
    }
}

/// Whether a path component names the dot-directory `dir` (`.git`,
/// `.socket`) on some filesystem this CLI runs on, by the rules git guards
/// its own tree with (`is_ntfs_dotgit`, `is_hfs_dotgit`): ASCII case is
/// folded (APFS, HFS+, NTFS), the code points HFS+ ignores are skipped,
/// the 8.3 short name NTFS gives it counts (`git~1`), and NTFS drops
/// trailing dots and spaces and reads `:` as the start of a stream name.
///
/// The one spelling rule for every path a repository-supplied file names
/// (a commit journal's entries, a vendor ledger's records): none of them
/// may reach `.git` under a name a plain comparison would miss.
pub fn names_dot_dir(component: &str, dir: &str) -> bool {
    let mut chars = component
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{200C}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{206A}'..='\u{206F}'
                    | '\u{FEFF}'
            )
        })
        .peekable();
    let (stem, short) = match chars.peek() {
        Some('.') => (dir, ""),
        Some(_) => (&dir[1..], "~1"),
        None => return false,
    };
    for expected in stem.chars().chain(short.chars()) {
        if !chars
            .next()
            .is_some_and(|c| c.eq_ignore_ascii_case(&expected))
        {
            return false;
        }
    }
    for c in chars {
        match c {
            '.' | ' ' => {}
            ':' | '\\' => return true,
            _ => return false,
        }
    }
    true
}

/// Whether any component of `path` names a `.git` directory
/// ([`names_dot_dir`]). No package lives inside one, and a write there
/// reaches the hooks and config git runs.
pub fn in_git_dir(path: &Path) -> bool {
    path.components().any(|c| match c {
        std::path::Component::Normal(part) => names_dot_dir(&part.to_string_lossy(), ".git"),
        _ => false,
    })
}

/// `Err` unless the entry `dest` would be created or replaced in a
/// directory that really lives inside `real_root` (already canonical) and
/// outside every `.git` directory. The nearest existing ancestor of
/// `dest`'s parent is resolved, so a link at any level between the root
/// and `dest` that leads out is caught; `dest` itself is not followed,
/// since a rename or unlink replaces the entry, not its target.
pub fn ensure_entry_within(real_root: &Path, dest: &Path, action: &str) -> std::io::Result<()> {
    let refuse = |why: String| {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to {action} {}: {why}", dest.display()),
        ))
    };
    if in_git_dir(real_root) {
        return refuse(format!(
            "{} is inside a .git directory",
            real_root.display()
        ));
    }
    let mut dir = dest.parent();
    while let Some(level) = dir {
        match std::fs::canonicalize(level) {
            Ok(real) if in_git_dir(&real) => {
                return refuse(format!("{} is inside a .git directory", real.display()))
            }
            Ok(real) if !real.starts_with(real_root) => {
                return refuse(format!(
                    "it resolves to {}, outside {}",
                    real.display(),
                    real_root.display()
                ))
            }
            Ok(_) => return Ok(()),
            Err(e) if crate::patch::apply::is_missing_path(&e) => dir = level.parent(),
            Err(e) => return Err(e),
        }
    }
    refuse("none of its directories exist".to_string())
}

/// Whether `dir` really (canonically) lives inside `root`. Both must
/// exist; an unresolvable path is reported as contained, so the caller's
/// own missing-file handling runs instead of a spurious refusal.
pub fn resolves_within(root: &Path, dir: &Path) -> bool {
    match (std::fs::canonicalize(root), std::fs::canonicalize(dir)) {
        (Ok(root), Ok(dir)) => dir.starts_with(root),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_and_missing_levels_are_not_links() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("p");
        std::fs::create_dir_all(p.join(".socket/vendor")).unwrap();
        assert_eq!(linked_level(&p, &p.join(".socket/vendor/npm/x")), None);
        assert_eq!(linked_level(&p, &p), None);
        assert!(ensure_unlinked(&p, &p.join(".socket/blobs/h"), "write").is_ok());
    }

    /// The outermost link wins, `.socket` itself counts (#887), and links
    /// at or above `root` are ignored.
    #[cfg(unix)]
    #[test]
    fn finds_the_outermost_link_below_root_only() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("shared");
        std::fs::create_dir_all(shared.join("vendor/npm")).unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        symlink(&shared, real.join(".socket")).unwrap();
        symlink(&real, tmp.path().join("alias")).unwrap();

        let path = real.join(".socket/vendor/npm");
        assert_eq!(linked_level(&real, &path), Some(real.join(".socket")));
        let alias = tmp.path().join("alias");
        assert_eq!(
            linked_level(&alias, &alias.join(".socket/vendor")),
            Some(alias.join(".socket")),
            "the project path being a link is fine; .socket below it is not"
        );
        let err = ensure_unlinked(&real, &path, "delete").unwrap_err();
        assert!(err.to_string().contains(LINKED_LEVEL_MARKER), "{err}");

        // A leaf link counts too (a planted `.socket/blobs/<hash>`).
        let q = tmp.path().join("q");
        std::fs::create_dir_all(q.join(".socket/blobs")).unwrap();
        symlink(tmp.path().join("victim"), q.join(".socket/blobs/h")).unwrap();
        assert_eq!(
            linked_level(&q.join(".socket"), &q.join(".socket/blobs/h")),
            Some(q.join(".socket/blobs/h"))
        );
        // Not below root: only the path itself is checked.
        assert_eq!(linked_level(&tmp.path().join("elsewhere"), &path), None);
        assert!(is_link(&real.join(".socket")));
    }

    /// `try_linked_level` surfaces a level it cannot probe (here ENOTDIR:
    /// a regular file used as a directory) where `linked_level` reads it as
    /// no link; a missing level is no link for both.
    #[cfg(unix)]
    #[test]
    fn try_linked_level_propagates_unprobeable_levels() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("file"), b"x").unwrap();
        let through_file = root.join("file/below");
        assert!(try_linked_level(root, &through_file).is_err());
        assert_eq!(linked_level(root, &through_file), None);
        assert_eq!(
            try_linked_level(root, &root.join("missing/deeper")).unwrap(),
            None
        );
    }

    /// `try_entry_type` reads only "not found" as nothing there. An entry
    /// it cannot probe (a parent that is a file; a directory it may not
    /// search) is an error naming the path, where `is_link` says "no link".
    #[cfg(unix)]
    #[test]
    fn try_entry_type_fails_closed_on_an_unprobeable_path() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("file"), b"x").unwrap();
        symlink(root.join("dir"), root.join("link")).unwrap();
        symlink(root.join("nowhere"), root.join("dangling")).unwrap();

        let kind = |name: &str| try_entry_type(&root.join(name)).unwrap();
        assert!(kind("dir").unwrap().is_dir());
        assert!(kind("file").unwrap().is_file());
        assert!(kind("link").unwrap().is_symlink());
        assert!(kind("dangling").unwrap().is_symlink());
        assert!(kind("missing").is_none());
        assert!(kind("missing/deeper").is_none());

        // The one check for a directory that is made, emptied or deleted
        // by path: a real directory, or nothing.
        ensure_dir_or_absent(&root.join("dir")).unwrap();
        ensure_dir_or_absent(&root.join("missing")).unwrap();
        for (name, why) in [
            ("file", "is not a directory"),
            ("link", "is not a directory"),
            ("dangling", "is not a directory"),
            ("file/below", "could not be checked"),
        ] {
            let err = ensure_dir_or_absent(&root.join(name))
                .unwrap_err()
                .to_string();
            assert!(err.contains(why) && err.contains(name), "{name}: {err}");
        }

        let through_file = root.join("file/below");
        let err = try_entry_type(&through_file).unwrap_err();
        assert!(
            err.to_string()
                .contains(&through_file.display().to_string())
                && err.to_string().contains("could not be checked"),
            "{err}"
        );
        assert!(!is_link(&through_file));

        // Root searches any directory: the permission case needs a user.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping the unreadable-directory case: running as root");
            return;
        }
        let locked = root.join("locked");
        std::fs::create_dir(&locked).unwrap();
        symlink(root.join("dir"), locked.join("planted")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let probed = try_entry_type(&locked.join("planted"));
        let seen = is_link(&locked.join("planted"));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = probed.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("planted"), "{err}");
        assert!(!seen, "`is_link` reads the planted link as no link");
    }

    #[test]
    fn in_git_dir_matches_git_spellings_only() {
        for yes in [".git", "a/.git/hooks", "a/.GIT", "a/git~1/x", "a/.git. /x"] {
            assert!(in_git_dir(Path::new(yes)), "{yes}");
        }
        for no in ["a/.github/x", ".gitignore", "repo.git/x", "git/x"] {
            assert!(!in_git_dir(Path::new(no)), "{no}");
        }
    }

    /// The entry's nearest existing directory must really lie inside the
    /// root and outside `.git`; the entry itself is not followed.
    #[cfg(unix)]
    #[test]
    fn ensure_entry_within_resolves_the_entry_directory() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("pkg");
        std::fs::create_dir_all(root.join("lib")).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(tmp.path().join(".git")).unwrap();
        symlink(&outside, root.join("out")).unwrap();
        symlink(tmp.path().join(".git"), root.join("git")).unwrap();
        symlink(root.join("lib"), root.join("alias")).unwrap();
        symlink(&outside, root.join("lib/leaf")).unwrap();
        let real = std::fs::canonicalize(&root).unwrap();

        for ok in ["lib/x", "lib/new/deeper/x", "alias/x", "lib/leaf", "x"] {
            ensure_entry_within(&real, &root.join(ok), "write")
                .unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in ["out/x", "out/new/x", "git/config"] {
            assert!(
                ensure_entry_within(&real, &root.join(bad), "write").is_err(),
                "{bad}"
            );
        }
        let in_git = std::fs::canonicalize(tmp.path().join(".git")).unwrap();
        assert!(ensure_entry_within(&in_git, &root.join("git/config"), "write").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolves_within_follows_links() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let vendor = tmp.path().join("vendor/acme");
        let source = tmp.path().join("packages/pkg");
        std::fs::create_dir_all(&vendor).unwrap();
        std::fs::create_dir_all(&source).unwrap();
        symlink(&source, vendor.join("pkg")).unwrap();
        std::fs::create_dir_all(vendor.join("real")).unwrap();
        let root = tmp.path().join("vendor");
        assert!(!resolves_within(&root, &vendor.join("pkg")));
        assert!(resolves_within(&root, &vendor.join("real")));
        assert!(
            resolves_within(&root, &vendor.join("missing")),
            "unresolvable passes"
        );
    }
}
