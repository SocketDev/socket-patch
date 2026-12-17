//! Filesystem helpers shared by the ecosystem crawlers, plus the
//! crate-wide atomic file writer ([`atomic_write_bytes`]).
//!
//! Each crawler walks one or more package directories and decides
//! whether each entry is a candidate package. The operations that
//! the ecosystem crawlers repeat are:
//!
//! - listing entries in a directory while tolerating permission /
//!   I/O errors (we treat an unreadable directory as "no entries");
//! - asking whether an entry is a directory while tolerating
//!   `file_type()` failures (we treat a stat error as "not a dir");
//! - asking whether an arbitrary path is a directory while tolerating
//!   stat errors ([`is_dir`], same "not a dir" fallback).
//!
//! Centralizing both keeps each crawler free of the
//! `match read_dir { Ok(rd) => rd, Err(_) => return … }` boilerplate
//! and gives integration tests a single function to drive when they
//! want to exercise the read_dir Err arm via `chmod 000`.
//!
//! Both helpers are async because the rest of the crawler code is —
//! they delegate to `tokio::fs`.
//!
//! # Symlinks
//!
//! `entry_is_dir` follows symlinks: ordinary entries answer from the
//! `DirEntry`'s cached file type (no extra stat), and symlink entries are
//! resolved through [`is_dir`] (follow-links `metadata()`), so a link to a
//! directory reports `true` — matching the historical behavior of the
//! crawlers (pnpm's content-addressed store relies on resolving symlinks
//! into `node_modules/.pnpm/*`).

use std::path::{Path, PathBuf};

use tokio::fs::DirEntry;

/// Keep walkdir 2's descriptor budget per walk. In walkdir 3 an
/// unrestricted walk can hold a directory open at every level, and
/// several crawlers may be walking deep package trees concurrently.
pub(crate) fn walk_dir(root: impl AsRef<Path>) -> walkdir::WalkDir {
    walkdir::WalkDir::new(root).max_open(10)
}

/// List the immediate children of `path`.
///
/// Returns an empty vector if the directory cannot be read (does not
/// exist, permission denied, etc.). If a later `next_entry` call
/// fails mid-iteration, the entries gathered so far are returned and
/// iteration stops. The crawlers treat all of these the same way:
/// surface whatever the readable portion of the subtree yields, but
/// don't abort the whole crawl.
pub(crate) async fn list_dir_entries(path: &Path) -> Vec<DirEntry> {
    let mut entries = match tokio::fs::read_dir(path).await {
        Ok(rd) => rd,
        Err(_) => return Vec::new(),
    };

    let mut out = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        out.push(entry);
    }
    out
}

/// Resolve whether `entry` is a directory, following symlinks.
///
/// Returns `false` if the stat fails (broken symlink, permission
/// error, etc.) — the caller then skips the entry rather than
/// aborting the walk.
///
/// `DirEntry::metadata()` does **not** traverse symlinks (it behaves
/// like `symlink_metadata`), so a symlink pointing at a directory
/// would wrongly report `false`. To honor the documented
/// symlink-following contract — which crawlers like deno/python/ruby
/// rely on for symlinked package directories — symlinks are resolved through
/// [`is_dir`]. Ordinary entries use their cached file type, avoiding an extra
/// stat for every directory visited by a crawler.
pub(crate) async fn entry_is_dir(entry: &DirEntry) -> bool {
    match entry.file_type().await {
        Ok(kind) if kind.is_symlink() => is_dir(&entry.path()).await,
        Ok(kind) => kind.is_dir(),
        Err(_) => false,
    }
}

/// Check whether `path` is a directory, following symlinks.
///
/// Returns `false` if the stat fails (missing path, broken symlink,
/// permission error, etc.) — the crawlers probe candidate package
/// roots and treat "can't stat" the same as "not there". The
/// `Path`-taking counterpart of [`entry_is_dir`].
pub(crate) async fn is_dir(path: &Path) -> bool {
    tokio::fs::metadata(path)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false)
}

/// Whether the file system holding `path` resolves names ASCII
/// case-insensitively, probed by looking `path` up with the case of its
/// last component flipped: the same file answers yes. `false` when that
/// cannot be shown (`path` missing, no ASCII letter in its name, a distinct
/// file under the flipped name).
pub async fn folds_case(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let flipped: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    if flipped == name {
        return false;
    }
    let (Ok(a), Ok(b)) = (
        tokio::fs::symlink_metadata(path).await,
        tokio::fs::symlink_metadata(path.with_file_name(&flipped)).await,
    ) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        // No stable file id on stable Rust here; Windows file systems fold
        // case, and a second, distinct entry under the flipped name is
        // practically never there.
        a.file_type() == b.file_type()
    }
}

/// Blocking twin of [`list_dir_entries`] for walkers that run whole on the
/// blocking pool (one hop per crawl instead of one per filesystem call).
///
/// Same tolerate-and-truncate contract — `None` when the directory cannot
/// be opened, and iteration stops at the first entry error — plus a
/// `complete` flag that is `false` when such an entry error cut the
/// listing short, so a caller that answers "is child X here?" from the
/// listing can tell a proven absence from an unread tail.
pub(crate) fn read_dir_entries_sync(path: &Path) -> Option<(Vec<std::fs::DirEntry>, bool)> {
    let entries = std::fs::read_dir(path).ok()?;
    let mut out = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => out.push(entry),
            Err(_) => return Some((out, false)),
        }
    }
    Some((out, true))
}

/// Blocking twin of [`is_dir`]: follows symlinks, and a failed stat means
/// "not a dir".
pub(crate) fn is_dir_sync(path: &Path) -> bool {
    std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

/// Run a blocking closure on tokio's blocking pool and hand back its value.
/// A panic inside `f` is re-raised on the awaiting task (the same outcome
/// as when the closure's body ran inline on that task); cancellation only
/// happens at runtime shutdown, when nothing is left to observe the value.
pub(crate) async fn run_blocking<T, F>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(value) => value,
        Err(err) => match err.try_into_panic() {
            Ok(payload) => std::panic::resume_unwind(payload),
            Err(err) => panic!("blocking crawl task cancelled: {err}"),
        },
    }
}

/// Check whether `path` is a regular file, following symlinks.
///
/// Returns `false` if the stat fails (missing path, broken symlink,
/// permission error, etc.) — the file-shaped sibling of [`is_dir`],
/// with the same "can't stat means not there" contract.
pub(crate) async fn is_file(path: &Path) -> bool {
    tokio::fs::metadata(path)
        .await
        .map(|m| m.is_file())
        .unwrap_or(false)
}

/// Open `path` read-only, requiring a regular file.
///
/// Returns the open handle plus its `fstat` metadata. Deriving the
/// metadata from the open descriptor — rather than `stat`-ing the path
/// separately — means the size and any bytes subsequently read cannot
/// come from different inodes, even if the path is renamed/replaced
/// concurrently (the patch engine reads files an attacker may swap at
/// any moment).
///
/// On Unix the open itself is non-blocking (`O_NONBLOCK`): a plain
/// `open(2)` of a FIFO with `O_RDONLY` waits for a writer that may
/// never come, which would hang the patch engine forever before the
/// regular-file guard below ever runs. `O_NONBLOCK` has no effect on
/// regular-file reads; the handle-based `is_file` check then rejects
/// FIFOs/devices/directories with `InvalidInput` instead of reading
/// them (on some platforms a directory reads as zero bytes, which
/// would otherwise be silently hashed as the empty blob).
///
/// One blocking-pool hop: the open + fstat run together in
/// [`open_regular_file_sync`], the single copy of the guard.
pub(crate) async fn open_regular_file(
    path: &Path,
) -> std::io::Result<(tokio::fs::File, std::fs::Metadata)> {
    let path = path.to_path_buf();
    let (file, metadata) = asyncify(move || open_regular_file_sync(&path)).await?;
    Ok((tokio::fs::File::from_std(file), metadata))
}

/// Read a regular file to a `String` through the FIFO-safe opener
/// (non-blocking open, fstat regular-file check on the opened descriptor)
/// that the ecosystem modules had each re-declared privately. Follows a
/// symlink to a regular file; a FIFO, directory or socket fails fast with
/// `InvalidInput` instead of wedging in open(2). Open + read are one
/// blocking-pool hop (like tokio's own `fs::read_to_string`). `pub` so the
/// CLI crate's raw `read_to_string` sites can share it.
pub async fn read_regular_to_string(path: &Path) -> std::io::Result<String> {
    if let Some(captured) = super::group_commit::read(path) {
        return captured.and_then(utf8);
    }
    let path = path.to_path_buf();
    asyncify(move || read_regular_to_string_sync(&path)).await
}

/// Read a binary regular file through the same FIFO-safe opener as text
/// lockfiles. A malformed or non-regular lockfile never blocks discovery.
pub async fn read_regular_to_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    if let Some(captured) = super::group_commit::read(path) {
        return captured;
    }
    let path = path.to_path_buf();
    asyncify(move || read_regular_to_bytes_sync(&path)).await
}

/// Reuse the byte buffer and report invalid text like `read_to_string`,
/// including its message (also used by the in-memory project view).
fn utf8(bytes: Vec<u8>) -> std::io::Result<String> {
    String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })
}

/// `remove_file` for a file the vendored run may have captured (a
/// pnpm-workspace.yaml, `nuget.config` or `.cargo/config.toml` it created,
/// a redirect ledger it emptied): inside an open
/// [`super::group_commit::GroupCommit`] the removal is captured with the
/// same `NotFound` semantics, otherwise it is a plain unlink.
pub async fn remove_file(path: &Path) -> std::io::Result<()> {
    match super::group_commit::capture_remove(path) {
        Some(result) => result,
        None => tokio::fs::remove_file(path).await,
    }
}

/// Whether `path` exists (following symlinks) as the running command sees
/// it: a file an open [`super::group_commit::GroupCommit`] captured answers
/// from the capture.
pub async fn file_exists(path: &Path) -> bool {
    match super::group_commit::exists(path) {
        Some(exists) => exists,
        None => tokio::fs::metadata(path).await.is_ok(),
    }
}

/// Run one blocking filesystem operation on tokio's blocking pool — the
/// same shape as tokio's internal `asyncify`, including its mapping of a
/// panicked/cancelled task to an `io::Error`.
pub(crate) async fn asyncify<T, F>(f: F) -> std::io::Result<T>
where
    F: FnOnce() -> std::io::Result<T> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::other("background task failed")),
    }
}

/// True when `path` ITSELF is a symbolic link (lstat; the link target is not
/// consulted, so a dangling link is still `true`). Writers that stage a
/// replacement next to `path` and rename over it would replace the link with
/// a regular file (leaving the target stale) — they use this to refuse
/// fail-closed before any write, mirroring the hosted replay guard.
pub async fn is_symlink(path: &Path) -> bool {
    crate::utils::containment::is_link(path)
}

/// Blocking twin of [`read_regular_to_string`] for the few synchronous
/// helpers that read project files (the hosted flow's pnpm-workspace probe):
/// same non-blocking open + fstat regular-file check, so a FIFO planted at
/// the path fails fast with `InvalidInput` instead of wedging in open(2).
/// Every other error keeps its kind (`NotFound`, `PermissionDenied`,
/// `InvalidData` from the UTF-8 decode) so callers can classify it.
pub fn read_regular_to_string_sync(path: &Path) -> std::io::Result<String> {
    read_regular_to_bytes_sync(path).and_then(utf8)
}

/// Raw-bytes twin of [`read_regular_to_string_sync`] for BINARY project
/// files the CLI captures verbatim (the hosted flow's pre-migration
/// `bun.lockb` snapshot): same non-blocking open + fstat regular-file check,
/// so a FIFO squatting the path fails fast with `InvalidInput` instead of
/// wedging in open(2) — and the caller can refuse BEFORE spawning a tool
/// that would block on the same FIFO. No UTF-8 decode, so a binary lock
/// never fails with `InvalidData`; every other error keeps its kind.
pub fn read_regular_to_bytes_sync(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    if let Some(captured) = super::group_commit::read(path) {
        return captured;
    }

    let (mut file, metadata) = open_regular_file_sync(path)?;
    let mut content = file_buffer(metadata.len())?;
    file.read_to_end(&mut content)?;
    Ok(content)
}

// A file length need not fit in this process's address space. Keep a
// failed reservation on the read-error path even inside a blocking task.
fn file_buffer(len: u64) -> std::io::Result<Vec<u8>> {
    let len = usize::try_from(len).map_err(|_| std::io::ErrorKind::OutOfMemory)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
    Ok(bytes)
}

/// The one regular-file guard: `O_NONBLOCK` open on Unix, then the
/// handle-based regular-file check. The async [`open_regular_file`] and every
/// reader above run this on the blocking pool; `pub(crate)` for the few
/// synchronous callers that must keep the handle (a `zip::ZipArchive` over a
/// committed wheel) rather than read it whole.
pub(crate) fn open_regular_file_sync(
    path: &Path,
) -> std::io::Result<(std::fs::File, std::fs::Metadata)> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;

    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok((file, metadata))
}

/// The first of `rels` (root-relative, in the caller's order) that is a
/// symbolic link — see [`is_symlink`]. Rewriters that are about to
/// stage-and-rename over a whole file set use this to refuse the entire set
/// fail-closed before the first write; a missing path (a file the rewrite
/// would CREATE) is not a link.
pub async fn first_symlink<'a>(
    root: &Path,
    rels: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    rels.into_iter()
        .find(|rel| crate::utils::containment::is_link(&root.join(rel)))
}

/// Remove the link at `path` itself — never its target. A symlink (file or
/// directory) on Unix, and a directory symlink or NTFS junction (which
/// `FileType` reports as `is_symlink()`; vlt and pnpm link packages with
/// junctions) on Windows, where the directory flavors need `remove_dir`
/// (`RemoveDirectoryW` deletes the reparse point and leaves the target) and
/// `remove_file` fails. Anything that is not a link fails with
/// `InvalidInput` and nothing is removed, so a caller that expected a link
/// never deletes a real file or directory in its place.
pub async fn remove_link(path: &Path) -> std::io::Result<()> {
    let file_type = tokio::fs::symlink_metadata(path).await?.file_type();
    if !file_type.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a link", path.display()),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt as _;
        if file_type.is_symlink_dir() {
            return tokio::fs::remove_dir(path).await;
        }
    }
    tokio::fs::remove_file(path).await
}

/// Return the raw `FileType` for `entry`, swallowing stat errors.
///
/// Use this instead of `entry_is_dir` when the caller needs to
/// distinguish real directories from symlinks (e.g. npm's pnpm
/// support: symlinks point into the content-addressed store and must
/// be treated as scannable-but-non-recurseable). The returned
/// `FileType` is the symlink-aware kind from `entry.file_type()`,
/// not the resolved-target kind from `metadata()`.
#[cfg(test)]
pub(crate) async fn entry_file_type(entry: &DirEntry) -> Option<std::fs::FileType> {
    entry.file_type().await.ok()
}

/// The user's home directory: `HOME`, then `USERPROFILE` (Windows), each
/// only when set, non-empty and rooted (absolute; on Windows a
/// current-drive `\Users\u` also counts); otherwise `None`. A relative or
/// empty value (stripped CI/container/sudo environments, `env -i`) would
/// turn every `home_dir().join(…)` probe into a CWD-relative path,
/// pointing the crawlers at directories inside the user's project as if
/// they were the per-user package roots (`~/.cargo`, `~/.nuget`, …), so a
/// caller with no home probes nothing there.
///
/// The home resolver for the crawlers' well-known per-user roots and
/// telemetry's home-dir redaction; [`home_from_env`] applies the same rule
/// to an injected environment (the Maven `~/.m2` default and the Python
/// crawler's pdm/poetry/pipenv seams). Readers that deliberately follow
/// another tool's own rule keep theirs: the repository walk's home stop
/// (git: `HOME` on Unix, `USERPROFILE` on Windows), Gradle's passwd-vs-
/// `$HOME` check, npm's `.npmrc` resolution, the socket-cli config
/// location and `update::state`'s cache-dir chain.
pub(crate) fn home_dir() -> Option<PathBuf> {
    home_from_env(|k| std::env::var_os(k))
}

/// [`home_dir`]'s rule over an injected environment lookup.
pub(crate) fn home_from_env(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .filter_map(var)
        .map(PathBuf::from)
        .find(|home| is_usable_home(home))
}

/// The account's home directory from the passwd database
/// (`getpwuid_r(getuid())->pw_dir`): what the JVM reports as `user.home`
/// on Linux and macOS, and the home cargo falls back to with `HOME` unset,
/// whatever `$HOME` says. `None` on Windows, and when there is no entry or
/// it names no directory. Looked up once per process (an NSS lookup may
/// reach a directory server).
#[cfg(unix)]
pub fn passwd_home() -> Option<PathBuf> {
    static HOME: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    HOME.get_or_init(lookup_passwd_home).clone()
}

#[cfg(unix)]
fn lookup_passwd_home() -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let uid = unsafe { libc::getuid() };
    let mut buf: Vec<libc::c_char> = vec![0; 4096];
    // SAFETY: an all-zero `passwd` is a valid out-parameter; it is only
    // read when `getpwuid_r` reports a result, and its strings point into
    // `buf`, which outlives every read below.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    loop {
        // SAFETY: `buf` is writable for `buf.len()` bytes.
        let rc =
            unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        if rc == libc::ERANGE && buf.len() < (1 << 20) {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        break;
    }
    if result.is_null() || pwd.pw_dir.is_null() {
        return None;
    }
    // SAFETY: a non-null `pw_dir` is a NUL-terminated string inside `buf`.
    let dir = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_bytes();
    (!dir.is_empty()).then(|| PathBuf::from(std::ffi::OsStr::from_bytes(dir)))
}

#[cfg(not(unix))]
pub fn passwd_home() -> Option<PathBuf> {
    None
}

/// Whether `home` may anchor per-user probes: not empty and not
/// CWD-relative.
pub(crate) fn is_usable_home(home: &Path) -> bool {
    home.has_root()
}

/// Atomically commit `content` to `path` via stage + fsync + rename.
///
/// The single shared implementation of the hardened-writer pattern used for
/// every user-owned file socket-patch edits (`go.mod`, `package.json`,
/// `pyproject.toml`, lockfiles, `.socket/vendor/state.json`, …). A bare
/// `fs::write` truncates the target before writing, so a crash, power loss, or
/// `ENOSPC` mid-write would leave the file torn or empty. Instead we stage a
/// sibling file, fsync it, then rename over the target (atomic on the same
/// filesystem), so a reader or recovering process only ever sees the complete
/// old or the complete new bytes.
///
/// **Copy-on-write guarantee** (the single source of truth the patch engine's
/// comments point at): `rename(2)` replaces only the *directory entry*, never
/// the bytes behind the old inode. A hardlinked sibling — pnpm's
/// content-addressable store, the bun / uv caches, Go's module cache — keeps
/// the old inode and its old content untouched, and a symlink sitting at the
/// destination is replaced *as a link* by a private regular file, never
/// written through to its target. No separate hardlink-break step is needed;
/// the write path is CoW-safe by construction.
///
/// Inside an open [`super::group_commit::GroupCommit`] a commit point under
/// its root is captured instead of written (see that module).
pub(crate) async fn atomic_write_bytes(path: &Path, content: &[u8]) -> std::io::Result<()> {
    write_atomic(path, content, WriteOpts::COMMIT_POINT).await
}

/// [`atomic_write_bytes`], but the new inode keeps the destination's existing
/// permission bits and, where the caller may set them, its owner and group
/// (when the destination exists).
///
/// The rename swaps in a fresh stage inode created with umask defaults, so the
/// plain writer resets a user-owned file's mode — a 0600 private package.json
/// silently becomes 0644, a 0664 group-writable one locks the group out. Use
/// this variant for files the *user* owns and we merely edit (package.json,
/// Gemfile, …), matching npm's write-file-atomic. The patch engine stages
/// its files through the same [`stage_blocking`], naming the mode and owner
/// itself (a patch-added file has no destination to copy them from). `pub`
/// (not `pub(crate)`): the CLI's hosted redirect writes user-owned lockfiles
/// through it too.
pub async fn atomic_write_bytes_preserving_mode(
    path: &Path,
    content: &[u8],
) -> std::io::Result<()> {
    write_atomic(
        path,
        content,
        WriteOpts {
            preserve_mode: true,
            ..WriteOpts::COMMIT_POINT
        },
    )
    .await
}

/// Write a file the user named on the command line (`vex --output`, the
/// embedded `--vex <path>`): a reader, or a failed write, sees the complete
/// old or the complete new bytes, never a prefix.
///
/// A regular file (or a symlink to one) is replaced by stage + rename, keeping
/// its permission bits; a symlink is written through to its target, as a
/// plain `write` would, so the user's link stays a link. Anything else that
/// already exists (`/dev/stdout`, a FIFO, a character device) has no inode to
/// swap, so it is written in place: on Windows a DOS device name (`NUL`,
/// `CON`, `COM1`) or a `\\.\` device path such as a named pipe, which std
/// reports as a file. A descriptor path, or a link to one (`/dev/stdout`,
/// `/dev/fd/1`, `/proc/self/fd/1`), is a stream too, even when the
/// descriptor behind it is a regular file (`--output /dev/stdout >
/// vex.json`): renaming over its target would detach the caller's open
/// descriptor, and on macOS `/dev/fd` holds no stage. Never captured by an
/// open group commit: the path is the user's output, not one of the run's
/// commit points.
pub async fn write_user_output(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let special = (cfg!(windows) && is_windows_device_path(path))
        || links_to_a_descriptor(path)
        || matches!(
            tokio::fs::metadata(path).await,
            Ok(meta) if !meta.is_file() && !meta.is_dir()
        );
    if special {
        return tokio::fs::write(path, content).await;
    }
    let target = tokio::fs::canonicalize(path)
        .await
        .unwrap_or_else(|_| path.to_path_buf());
    write_atomic(
        &target,
        content,
        WriteOpts {
            preserve_mode: true,
            ..WriteOpts::UNSYNCED
        },
    )
    .await
}

/// Whether `path`, or any hop of the symlink chain its final component
/// starts, names a file descriptor: `/dev/stdin`, `/dev/stdout`,
/// `/dev/stderr`, `/dev/fd/<n>` or `/proc/<pid>/fd/<n>`. Only those: a
/// regular file elsewhere under `/dev` (`/dev/shm`) or `/proc`
/// (`/proc/self/cwd/…`) keeps the stage + rename. The chain is read link by
/// link, never canonicalized: `/proc/self/fd/1` resolves to the regular file
/// behind the descriptor, which is exactly what must not be renamed over.
fn links_to_a_descriptor(path: &Path) -> bool {
    fn is_descriptor(path: &Path) -> bool {
        let parts: Vec<_> = path.components().map(|c| c.as_os_str()).collect();
        match parts.as_slice() {
            [root, dev, name] if *root == "/" && *dev == "dev" => {
                *name == "stdin" || *name == "stdout" || *name == "stderr"
            }
            [root, dev, fd, _] if *root == "/" && *dev == "dev" => *fd == "fd",
            [root, proc, _, fd, _] if *root == "/" && *proc == "proc" => *fd == "fd",
            _ => false,
        }
    }
    let mut hop = path.to_path_buf();
    // The kernel's own loop limit for symlink resolution.
    for _ in 0..40 {
        if is_descriptor(&hop) {
            return true;
        }
        let Ok(target) = std::fs::read_link(&hop) else {
            return false;
        };
        hop = match hop.parent() {
            Some(dir) if target.is_relative() => dir.join(target),
            _ => target,
        };
    }
    false
}

/// Whether Windows resolves `path` to a device rather than a file: the
/// `\\.\` device namespace (named pipes, `\\.\COM1`), or a final
/// component whose name before the first dot, trailing spaces dropped, is a
/// reserved DOS device (`NUL`, `nul.json`, `CON`, `COM1`, `LPT9`, …).
/// Spelled on the path's text so it runs, and is tested, on every platform.
pub fn is_windows_device_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    if text.starts_with("\\\\.\\") || text.starts_with("//./") {
        return true;
    }
    let name = text.rsplit(['/', '\\']).next().unwrap_or("");
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let bytes = stem.as_bytes();
            bytes.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && (b'1'..=b'9').contains(&bytes[3])
        }
    }
}

/// Atomically write a CONTENT-VERIFIED artifact (a vendored `.tgz`, wheel,
/// jar, marker, …) via stage + rename, without an fsync: the next durable
/// commit point's [`super::durability::barrier`] makes it durable before
/// anything that names it is, and every later run re-verifies its bytes
/// (see `super::durability` for the crash-safety argument). Readers still
/// only ever see the complete old or the complete new bytes.
pub(crate) async fn atomic_write_artifact(path: &Path, content: &[u8]) -> std::io::Result<()> {
    write_atomic(path, content, WriteOpts::ARTIFACT).await
}

/// [`atomic_write_artifact`] keeping the destination's permission bits — a
/// vendored copy's own files (the cargo copy's `Cargo.toml` the version tag
/// rewrites) keep the mode the copy was built with.
pub(crate) async fn atomic_write_artifact_preserving_mode(
    path: &Path,
    content: &[u8],
) -> std::io::Result<()> {
    write_atomic(
        path,
        content,
        WriteOpts {
            preserve_mode: true,
            ..WriteOpts::ARTIFACT
        },
    )
    .await
}

/// A group commit's file replacement (see [`super::group_commit`]): stage +
/// rename like the durable writers, keeping the destination's mode when
/// `preserve_mode`, but without the fsync — the commit's barrier syncs every
/// replaced file at once, and its journal already holds the bytes.
pub(crate) async fn atomic_write_unsynced(
    path: &Path,
    content: &[u8],
    preserve_mode: bool,
) -> std::io::Result<()> {
    write_atomic(
        path,
        content,
        WriteOpts {
            preserve_mode,
            ..WriteOpts::UNSYNCED
        },
    )
    .await
}

/// The blocking durable writer the group-commit replay runs under the apply
/// lock: stage (with the destination's mode when `preserve_mode`) + fsync +
/// rename + directory fsync. No capture and no barrier: the replay is the
/// group commit's own write-out.
pub(crate) fn atomic_write_sync(
    path: &Path,
    content: &[u8],
    preserve_mode: bool,
) -> std::io::Result<()> {
    stage_and_rename_blocking(path, content, preserve_mode, true)
}

/// What one atomic write does around its stage + rename. Every public
/// writer above is one of these policies; [`write_atomic`] and
/// [`stage_and_rename_blocking`] are the only code that acts on them.
#[derive(Clone, Copy)]
struct WriteOpts {
    /// Inside an open group commit, capture the write instead of making it.
    capture: bool,
    /// A durable commit point: run the durability barrier first, fsync the
    /// stage, and fsync the parent directory after the rename.
    durable: bool,
    /// The new inode keeps the destination's permission bits and, where
    /// the caller may set them, its owner and group.
    preserve_mode: bool,
    /// Record the written path for the next durability barrier.
    record: bool,
}

impl WriteOpts {
    const COMMIT_POINT: Self = Self {
        capture: true,
        durable: true,
        preserve_mode: false,
        record: false,
    };
    const ARTIFACT: Self = Self {
        capture: false,
        durable: false,
        preserve_mode: false,
        record: true,
    };
    const UNSYNCED: Self = Self {
        capture: false,
        durable: false,
        preserve_mode: false,
        record: false,
    };
}

/// The async writers' shared body: capture or barrier per `opts`, then the
/// one blocking stage-and-rename core on tokio's blocking pool.
async fn write_atomic(path: &Path, content: &[u8], opts: WriteOpts) -> std::io::Result<()> {
    if opts.capture && super::group_commit::capture_write(path, content, opts.preserve_mode) {
        return Ok(());
    }
    if opts.durable {
        // A durable commit point: every artifact written without an fsync
        // so far is made durable first, so this file never names bytes that
        // could still be lost (see `super::durability`).
        super::durability::barrier().await?;
    }
    let (owned_path, owned) = (path.to_path_buf(), content.to_vec());
    run_blocking(move || {
        stage_and_rename_blocking(&owned_path, &owned, opts.preserve_mode, opts.durable)
    })
    .await?;
    if opts.record {
        super::durability::record(path);
    }
    Ok(())
}

/// The sibling stage `path` is written to before the rename: a leading dot
/// keeps it out of editor/glob views, the uuid suffix keeps concurrent
/// writers of the same file from colliding. `prefix` is `.socket-stage-` for
/// every [`utils::fs`](self) writer and `.socket-dl-` for the blob cache.
/// The only place a stage name is built.
pub(crate) fn stage_path(path: &Path, prefix: &str) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    parent.join(format!("{prefix}{stem}-{}", uuid::Uuid::new_v4()))
}

/// How a stage file is opened. On Unix, when the destination's permissions
/// are being preserved, the stage is CREATED with those bits (narrowed
/// further by the umask) rather than the 0666 & ~umask default: the full
/// new content — a `.npmrc` `_authToken`, a 0600 private manifest — is
/// written and fsynced into the stage before the final chmod, so a
/// default-mode stage would expose it to other local users for the whole
/// write, and leave a world-readable copy behind if the process is killed
/// before the rename.
fn stage_open_options(perms: Option<&std::fs::Permissions>) -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(p) = perms {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Permission bits only (never setuid/setgid/sticky on a stage). A
        // read-only mode (0400) is fine: O_CREAT still hands back a
        // writable descriptor for the file it just created.
        options.mode(p.mode() & 0o777);
    }
    #[cfg(not(unix))]
    let _ = perms;
    options
}

/// The permission bits a staged file is given before its rename.
#[derive(Debug, Clone, Default)]
pub(crate) enum StageMode {
    /// What the umask leaves of `0o666`.
    #[default]
    Default,
    /// The bits of an existing file, bit for bit (setuid, setgid and
    /// sticky included).
    Of(std::fs::Permissions),
    /// Read-only for everyone: `0o444`, the read-only attribute off Unix.
    ReadOnly,
}

/// The mode and owner a staged file carries BEFORE it is renamed into
/// place, so the rename is the only step that changes what the destination
/// holds: no reader, and no interruption, finds the new bytes under other
/// permission bits or another owner.
#[derive(Debug, Clone, Default)]
pub(crate) struct StageAttrs {
    pub mode: StageMode,
    /// Unix uid and gid, best-effort (see [`Staged::owner_error`]); `None`
    /// keeps the creating process's. Ignored off Unix.
    pub owner: Option<(u32, u32)>,
}

impl StageAttrs {
    /// The mode and owner of the existing file `meta` describes.
    pub(crate) fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let owner = {
            use std::os::unix::fs::MetadataExt;
            Some((meta.uid(), meta.gid()))
        };
        #[cfg(not(unix))]
        let owner = None;
        Self {
            mode: StageMode::Of(meta.permissions()),
            owner,
        }
    }
}

/// When a stage's bytes reach the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StageSync {
    /// At the next durability barrier, which reopens the file by path
    /// (`super::durability::record`). Off Unix the stage is synced here
    /// instead, through its own handle (see [`stage_blocking`]).
    Deferred,
    /// `fsync` here, without the device-cache flush: the caller stages a
    /// batch and flushes each device once
    /// (`super::durability::flush_devices_blocking`) before the first
    /// rename.
    Batched,
    /// Durable on return (`sync_all`).
    Now,
}

/// A file staged beside its destination, complete: content, owner and mode.
/// [`Staged::commit`] renames it into place; [`Staged::discard`] removes it.
#[derive(Debug)]
pub(crate) struct Staged {
    stage: PathBuf,
    dest: PathBuf,
    /// Why the stage could not be given the owner [`StageAttrs::owner`]
    /// asked for (an unprivileged caller cannot give a file away). The
    /// stage keeps the creating process's uid; the group is still kept when
    /// the caller belongs to it.
    pub owner_error: Option<std::io::Error>,
    /// Off Unix a patch-added file's read-only attribute is set after the
    /// rename, as it always was there.
    #[cfg(not(unix))]
    read_only_after: bool,
}

impl Staged {
    /// Where the staged file sits until it is committed.
    pub(crate) fn stage(&self) -> &Path {
        &self.stage
    }

    /// Rename the stage onto its destination. The stage is left in place
    /// when the rename fails, for [`Staged::discard`].
    pub(crate) fn commit(&self) -> std::io::Result<()> {
        std::fs::rename(&self.stage, &self.dest)?;
        #[cfg(not(unix))]
        if self.read_only_after {
            if let Ok(meta) = std::fs::metadata(&self.dest) {
                let mut perms = meta.permissions();
                perms.set_readonly(true);
                let _ = std::fs::set_permissions(&self.dest, perms);
            }
        }
        Ok(())
    }

    /// Remove a stage that was not (or could not be) committed.
    pub(crate) fn discard(&self) {
        let _ = std::fs::remove_file(&self.stage);
    }
}

/// Give a stage the uid and gid `owner`, best-effort like npm's
/// write-file-atomic: the fresh inode belongs to the euid/egid of this
/// process, so a root run over a user's checkout (a Docker bind mount,
/// `sudo`) would otherwise hand their `poetry.lock` to root, and a run in a
/// shared group checkout would move it to the runner's primary group
/// (#1635). An unprivileged caller can't give a file away (EPERM), but it
/// may still keep the group when it belongs to it; the error of the full
/// change is returned either way.
#[cfg(unix)]
fn give_owner(stage: &std::fs::File, (uid, gid): (u32, u32)) -> std::io::Result<()> {
    use std::os::unix::fs::{fchown, MetadataExt};
    let now = stage.metadata()?;
    if (now.uid(), now.gid()) == (uid, gid) {
        return Ok(());
    }
    fchown(stage, Some(uid), Some(gid)).inspect_err(|_| {
        if now.gid() != gid {
            let _ = fchown(stage, None::<u32>, Some(gid));
        }
    })
}

/// Stage `content` next to `dest` with the mode and owner of `attrs`: the
/// first half of every atomic write, and the only code that gives a stage
/// its permissions. Nothing is left behind on `Err`.
///
/// Off Unix every stage is fsynced here, through its own writable handle:
/// Windows' `FlushFileBuffers` needs write access, so the barrier cannot
/// sync the file later by reopening its path (a read-only open is refused
/// with `ERROR_ACCESS_DENIED`, and a write open is refused for a read-only
/// artifact) — see `super::durability::sync_all_blocking`.
pub(crate) fn stage_blocking(
    dest: &Path,
    content: &[u8],
    attrs: &StageAttrs,
    sync: StageSync,
) -> std::io::Result<Staged> {
    stage_blocking_as(dest, ".socket-stage-", content, attrs, sync)
}

/// [`stage_blocking`] with the stage named `<prefix><file name>-<uuid>`:
/// for a caller that must tell its stages from every other's by name.
pub(crate) fn stage_blocking_as(
    dest: &Path,
    prefix: &str,
    content: &[u8],
    attrs: &StageAttrs,
    sync: StageSync,
) -> std::io::Result<Staged> {
    use std::io::Write as _;
    let perms = match &attrs.mode {
        StageMode::Default => None,
        StageMode::Of(perms) => Some(perms.clone()),
        #[cfg(unix)]
        StageMode::ReadOnly => {
            use std::os::unix::fs::PermissionsExt;
            Some(std::fs::Permissions::from_mode(0o444))
        }
        #[cfg(not(unix))]
        StageMode::ReadOnly => None,
    };
    let stage = stage_path(dest, prefix);

    // `create_new` failing leaves no stage to clean up; every step after it
    // does, so they share one error arm.
    let mut file = stage_open_options(perms.as_ref()).open(&stage)?;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut owner_error = None;
    let written = (|| {
        // An unbuffered `std::fs::File`: a failed stage write (ENOSPC, EIO,
        // quota) surfaces here, before the truncated stage could be renamed
        // over the intact target.
        file.write_all(content)?;
        // Owner before the fsync, so a durable write syncs it too, and
        // before the mode: `chown(2)` clears setuid/setgid, so the chmod
        // below must run last to restore the bits exactly.
        #[cfg(unix)]
        if let Some(owner) = attrs.owner {
            owner_error = give_owner(&file, owner).err();
        }
        match sync {
            StageSync::Now => file.sync_all()?,
            StageSync::Batched if super::durability::DEFERS_FILE_SYNC => {
                super::durability::plain_fsync(&file)?
            }
            StageSync::Deferred if super::durability::DEFERS_FILE_SYNC => {}
            StageSync::Batched | StageSync::Deferred => file.sync_all()?,
        }
        // The mode goes on the stage *before* the rename so the file never
        // appears at the destination with the wrong bits, even briefly. The
        // content is already written through the open handle, so a
        // restrictive mode (0400, 0000) cannot fail the write. A stage that
        // already has the bits is left alone: a filesystem without
        // permissions (vfat, some CIFS mounts) refuses every chmod, and
        // there every file has the same bits anyway.
        if let Some(perms) = perms {
            if !has_mode(&file, &perms) {
                file.set_permissions(perms)?;
            }
        }
        Ok(())
    })();
    // Closed before the rename (Windows refuses to rename an open file) and
    // before the error arm's unlink.
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&stage);
        return Err(e);
    }
    Ok(Staged {
        stage,
        dest: dest.to_path_buf(),
        owner_error,
        #[cfg(not(unix))]
        read_only_after: matches!(attrs.mode, StageMode::ReadOnly),
    })
}

/// Whether the open `file` already carries the permission bits `perms`.
fn has_mode(file: &std::fs::File, perms: &std::fs::Permissions) -> bool {
    let Ok(now) = file.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        now.permissions().mode() & 0o7777 == perms.mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        now.permissions().readonly() == perms.readonly()
    }
}

/// Stage `content` next to `path` and rename it over `path` — the one
/// stage-and-rename core every writer above runs. `preserve_mode` keeps the
/// destination's permission bits and, where the caller may set them, its
/// owner and group; `durable` fsyncs the stage before the rename and the
/// parent directory after it.
fn stage_and_rename_blocking(
    path: &Path,
    content: &[u8],
    preserve_mode: bool,
    durable: bool,
) -> std::io::Result<()> {
    let attrs = preserve_mode
        .then(|| std::fs::metadata(path).ok())
        .flatten()
        .map(|dest| StageAttrs::of(&dest))
        .unwrap_or_default();
    let sync = if durable {
        StageSync::Now
    } else {
        StageSync::Deferred
    };
    let staged = stage_blocking(path, content, &attrs, sync)?;
    if let Err(e) = staged.commit() {
        staged.discard();
        return Err(e);
    }

    // The rename only updated the parent directory entry; fsync the
    // directory so the rename itself survives a crash. Best-effort, Unix
    // only.
    #[cfg(unix)]
    if durable {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_walk_finishes_siblings_with_a_bounded_number_of_open_directories() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut dir = root.clone();
        for _ in 0..24 {
            std::fs::write(dir.join("sibling"), []).unwrap();
            dir.push("d");
            std::fs::create_dir(&dir).unwrap();
        }
        let mut siblings = 0;
        for entry in walk_dir(&root) {
            let entry = entry.unwrap();
            siblings += usize::from(entry.file_type().is_file());
            #[cfg(target_os = "linux")]
            if entry.path() == dir {
                // Only count handles in this test's tree, even when other
                // tests have files open in the same process.
                let open = std::fs::read_dir("/proc/self/fd")
                    .unwrap()
                    .flatten()
                    .filter_map(|fd| std::fs::read_link(fd.path()).ok())
                    .filter(|path| path.starts_with(&root))
                    .count();
                assert!(open <= 10, "walk held {open} directories open");
            }
        }
        assert_eq!(siblings, 24);
    }

    #[tokio::test]
    async fn list_dir_entries_empty_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = list_dir_entries(tmp.path()).await;
        assert!(entries.is_empty());
    }

    #[tokio::test]
    async fn list_dir_entries_missing_path_returns_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let entries = list_dir_entries(&tmp.path().join("does-not-exist")).await;
        assert!(entries.is_empty());
    }

    #[tokio::test]
    async fn list_dir_entries_returns_children() {
        let tmp = tempfile::tempdir().unwrap();
        tokio::fs::create_dir(tmp.path().join("a")).await.unwrap();
        tokio::fs::create_dir(tmp.path().join("b")).await.unwrap();
        tokio::fs::write(tmp.path().join("c.txt"), b"")
            .await
            .unwrap();
        let mut names: Vec<String> = list_dir_entries(tmp.path())
            .await
            .into_iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert_eq!(names, vec!["a", "b", "c.txt"]);
    }

    #[tokio::test]
    async fn entry_is_dir_distinguishes_dir_and_file() {
        let tmp = tempfile::tempdir().unwrap();
        tokio::fs::create_dir(tmp.path().join("d")).await.unwrap();
        tokio::fs::write(tmp.path().join("f"), b"x").await.unwrap();
        let entries = list_dir_entries(tmp.path()).await;
        for entry in entries {
            let name = entry.file_name().to_string_lossy().to_string();
            let is_dir = entry_is_dir(&entry).await;
            match name.as_str() {
                "d" => assert!(is_dir),
                "f" => assert!(!is_dir),
                other => panic!("unexpected entry: {other}"),
            }
        }
    }

    /// Regression: `entry_is_dir` must follow symlinks. A symlink that
    /// points at a directory has to report `true`, otherwise crawlers
    /// silently skip symlinked package directories (pnpm stores,
    /// virtualenvs, vendored gems, etc.). `DirEntry::metadata()` does
    /// NOT traverse symlinks, so this guards against regressing back to
    /// it.
    #[cfg(unix)]
    #[tokio::test]
    async fn entry_is_dir_follows_symlink_to_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real_dir");
        tokio::fs::create_dir(&target).await.unwrap();
        tokio::fs::symlink(&target, tmp.path().join("link_to_dir"))
            .await
            .unwrap();

        let entries = list_dir_entries(tmp.path()).await;
        let link = entries
            .into_iter()
            .find(|e| e.file_name().to_string_lossy() == "link_to_dir")
            .expect("symlink entry present");
        assert!(
            entry_is_dir(&link).await,
            "symlink pointing at a directory must resolve to is_dir = true"
        );
    }

    /// A symlink pointing at a regular file must report `false`, and a
    /// broken/dangling symlink must report `false` rather than panic.
    #[cfg(unix)]
    #[tokio::test]
    async fn entry_is_dir_symlink_to_file_and_broken_link() {
        let tmp = tempfile::tempdir().unwrap();
        let file_target = tmp.path().join("real_file");
        tokio::fs::write(&file_target, b"x").await.unwrap();
        tokio::fs::symlink(&file_target, tmp.path().join("link_to_file"))
            .await
            .unwrap();
        tokio::fs::symlink(
            tmp.path().join("missing_target"),
            tmp.path().join("dangling"),
        )
        .await
        .unwrap();

        for entry in list_dir_entries(tmp.path()).await {
            let name = entry.file_name().to_string_lossy().to_string();
            let is_dir = entry_is_dir(&entry).await;
            match name.as_str() {
                "real_file" | "link_to_file" | "dangling" => {
                    assert!(!is_dir, "{name} should not be a dir");
                }
                other => panic!("unexpected entry: {other}"),
            }
        }
    }

    /// `is_dir` reports directories, and falls back to `false` for
    /// files, missing paths, and (via `metadata`'s symlink-following)
    /// resolves links to their target kind.
    #[tokio::test]
    async fn is_dir_dir_file_and_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        tokio::fs::create_dir(&dir).await.unwrap();
        let file = tmp.path().join("f");
        tokio::fs::write(&file, b"x").await.unwrap();

        assert!(is_dir(&dir).await);
        assert!(!is_dir(&file).await);
        assert!(!is_dir(&tmp.path().join("missing")).await);
    }

    /// Regression: `list_dir_entries` must hit the `read_dir` Err arm
    /// when handed a path that is a regular file (not a directory) and
    /// return an empty vec rather than panic. Crawlers routinely probe
    /// candidate paths that may turn out to be files (e.g. a stray
    /// `node_modules` that is actually a file), and rely on this
    /// fail-soft behavior.
    #[tokio::test]
    async fn list_dir_entries_on_a_file_returns_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("not_a_dir");
        tokio::fs::write(&file, b"x").await.unwrap();
        let entries = list_dir_entries(&file).await;
        assert!(
            entries.is_empty(),
            "read_dir on a regular file must yield no entries"
        );
    }

    /// Regression: `entry_is_dir` must resolve a *chain* of symlinks,
    /// not just a single hop. `link_a -> link_b -> real_dir` has to
    /// report `true`; otherwise a crawler walking through indirection
    /// (common in pnpm/virtualenv layouts) would silently skip the
    /// package directory.
    #[cfg(unix)]
    #[tokio::test]
    async fn entry_is_dir_follows_symlink_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real_dir");
        tokio::fs::create_dir(&real_dir).await.unwrap();
        let link_b = tmp.path().join("link_b");
        tokio::fs::symlink(&real_dir, &link_b).await.unwrap();
        // link_a points at link_b, which points at real_dir.
        tokio::fs::symlink(&link_b, tmp.path().join("link_a"))
            .await
            .unwrap();

        let link = list_dir_entries(tmp.path())
            .await
            .into_iter()
            .find(|e| e.file_name().to_string_lossy() == "link_a")
            .expect("chained symlink entry present");
        assert!(
            entry_is_dir(&link).await,
            "a chain of symlinks ending at a directory must resolve to is_dir = true"
        );
    }

    /// `entry_file_type` reports the plain kinds (dir / file) faithfully
    /// when no symlink is involved — it only diverges from
    /// `entry_is_dir` on links.
    #[tokio::test]
    async fn entry_file_type_reports_plain_dir_and_file() {
        let tmp = tempfile::tempdir().unwrap();
        tokio::fs::create_dir(tmp.path().join("d")).await.unwrap();
        tokio::fs::write(tmp.path().join("f"), b"x").await.unwrap();
        for entry in list_dir_entries(tmp.path()).await {
            let name = entry.file_name().to_string_lossy().to_string();
            let ft = entry_file_type(&entry).await.expect("file_type available");
            match name.as_str() {
                "d" => {
                    assert!(ft.is_dir() && !ft.is_symlink(), "d is a plain dir");
                }
                "f" => {
                    assert!(ft.is_file() && !ft.is_symlink(), "f is a plain file");
                }
                other => panic!("unexpected entry: {other}"),
            }
        }
    }

    /// The preserving writer re-applies the destination's mode to the new
    /// inode (0744's exec bit cannot come from a 0666-based create, so this
    /// is red under any umask if preservation regresses), while a missing
    /// destination is simply created with umask defaults.
    #[cfg(unix)]
    #[tokio::test]
    async fn atomic_write_preserving_mode_keeps_dest_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f");
        tokio::fs::write(&path, b"old").await.unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o744)).unwrap();

        atomic_write_bytes_preserving_mode(&path, b"new")
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"new");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o744, "existing mode must survive the rename");

        let fresh = tmp.path().join("fresh");
        atomic_write_bytes_preserving_mode(&fresh, b"x")
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&fresh).await.unwrap(), b"x");
    }

    /// A mode-preserving write keeps the destination's owner and group too
    /// (#1635): a root run over a user's `poetry.lock` (a Docker bind mount,
    /// `sudo`) must not hand the file to root, or Poetry can no longer
    /// rewrite its own lock in place. Every preserving writer runs the one
    /// stage core, so each is checked; the plain writer keeps umask/euid
    /// defaults. The chown runs before the chmod, so a setuid bit survives.
    #[cfg(unix)]
    #[tokio::test]
    async fn preserving_writes_keep_the_destination_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipping: giving a file to another uid needs root");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let fresh = |name: &str| {
            let path = tmp.path().join(name);
            std::fs::write(&path, b"old").unwrap();
            std::os::unix::fs::chown(&path, Some(1000), Some(1001)).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4754)).unwrap();
            path
        };
        let owner_and_mode = |path: &Path| {
            let meta = std::fs::metadata(path).unwrap();
            (meta.uid(), meta.gid(), meta.mode() & 0o7777)
        };

        let path = fresh("poetry.lock");
        atomic_write_bytes_preserving_mode(&path, b"new")
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(owner_and_mode(&path), (1000, 1001, 0o4754));

        let path = fresh("sync.lock");
        atomic_write_sync(&path, b"new", true).unwrap();
        assert_eq!(owner_and_mode(&path), (1000, 1001, 0o4754));

        let path = fresh("unsynced.lock");
        atomic_write_unsynced(&path, b"new", true).await.unwrap();
        assert_eq!(owner_and_mode(&path), (1000, 1001, 0o4754));

        let path = fresh("plain");
        atomic_write_bytes(&path, b"new").await.unwrap();
        let (uid, _, _) = owner_and_mode(&path);
        assert_eq!(uid, 0, "the plain writer is not preserving");
    }

    /// An unprivileged run can't give a file to another user, but it can
    /// keep the group of a shared checkout (`ubuntu:devs` must not become
    /// `ubuntu:ubuntu`, locking the other `devs` out, #1635), since the
    /// caller may chgrp its own file to any group it belongs to.
    #[cfg(unix)]
    #[tokio::test]
    async fn preserving_write_keeps_a_supplementary_group() {
        use std::os::unix::fs::MetadataExt;
        let egid = unsafe { libc::getegid() };
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        let mut groups = vec![0 as libc::gid_t; count.max(0) as usize];
        let count = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        groups.truncate(count.max(0) as usize);
        let Some(&group) = groups.iter().find(|g| **g != egid) else {
            eprintln!("skipping: the caller has no supplementary group");
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("poetry.lock");
        std::fs::write(&path, b"old").unwrap();
        std::os::unix::fs::chown(&path, None, Some(group)).unwrap();

        atomic_write_bytes_preserving_mode(&path, b"new")
            .await
            .unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.uid(), unsafe { libc::geteuid() });
        assert_eq!(meta.gid(), group, "the shared group must survive");
    }

    /// The stage of a mode-preserving write is CREATED with the preserved
    /// bits, never the 0666 & ~umask default: the full new content (a
    /// `.npmrc` auth token) is written and fsynced into it before the final
    /// chmod, and a killed process leaves it behind (a 0600 destination's
    /// stage must not come out 0644 under umask 022).
    #[cfg(unix)]
    #[tokio::test]
    async fn preserving_stage_is_created_with_the_destination_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        for mode in [0o600, 0o400, 0o640] {
            let stage = tmp.path().join(format!(".socket-stage-npmrc-{mode:o}"));
            let perms = std::fs::Permissions::from_mode(mode);
            let mut file = stage_open_options(Some(&perms)).open(&stage).unwrap();
            use std::io::Write as _;
            // A read-only preserved mode still yields a writable stage fd.
            file.write_all(b"//r/:_authToken=secret\n").unwrap();
            let got = std::fs::metadata(&stage).unwrap().permissions().mode() & 0o777;
            assert_eq!(got & !mode, 0, "stage {got:o} must not exceed {mode:o}");
            assert_eq!(
                got & 0o077 & !mode,
                0,
                "no group/other bits beyond {mode:o}"
            );
        }
        // No preserved mode: the plain umask default, as before.
        let plain = tmp.path().join(".socket-stage-plain");
        stage_open_options(None).open(&plain).unwrap();
        assert!(plain.is_file());
    }

    /// Every former stage-and-rename copy now runs [`stage_and_rename_blocking`]:
    /// each of the six writers, on a 0600 destination, writes the exact bytes,
    /// leaves no stage behind, and keeps the 0600 bits exactly when its policy
    /// preserves mode (the blocking and async writers agree, #728).
    #[cfg(unix)]
    #[tokio::test]
    async fn every_writer_shares_one_stage_and_rename_core() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let fresh_mode = {
            let probe = tmp.path().join("probe");
            std::fs::write(&probe, b"").unwrap();
            let m = std::fs::metadata(&probe).unwrap().permissions().mode() & 0o777;
            std::fs::remove_file(&probe).unwrap();
            m
        };
        assert_ne!(fresh_mode, 0o600, "umask must make 0600 distinguishable");
        let cases: [(&str, bool); 9] = [
            ("bytes", false),
            ("bytes_preserving", true),
            ("artifact", false),
            ("artifact_preserving", true),
            ("unsynced_plain", false),
            ("unsynced_preserving", true),
            ("sync_plain", false),
            ("sync_preserving", true),
            ("user_output", true),
        ];
        for (name, preserves) in cases {
            let dir = tmp.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join("f");
            std::fs::write(&path, b"old").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let content = format!("new-{name}");
            let content = content.as_bytes();
            match name {
                "bytes" => atomic_write_bytes(&path, content).await,
                "bytes_preserving" => atomic_write_bytes_preserving_mode(&path, content).await,
                "artifact" => atomic_write_artifact(&path, content).await,
                "artifact_preserving" => {
                    atomic_write_artifact_preserving_mode(&path, content).await
                }
                "unsynced_plain" => atomic_write_unsynced(&path, content, false).await,
                "unsynced_preserving" => atomic_write_unsynced(&path, content, true).await,
                "sync_plain" => atomic_write_sync(&path, content, false),
                "sync_preserving" => atomic_write_sync(&path, content, true),
                "user_output" => write_user_output(&path, content).await,
                _ => unreachable!(),
            }
            .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(std::fs::read(&path).unwrap(), content, "{name}");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            let want = if preserves { 0o600 } else { fresh_mode };
            assert_eq!(mode, want, "{name}: mode {mode:o}, want {want:o}");
            let names: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, ["f"], "{name}: stage litter {names:?}");
        }
    }

    /// A user-named output path (`vex --output`) keeps what the user put
    /// there: a symlink stays a link and its target gets the new bytes, a
    /// character device (`/dev/null`, like `/dev/stdout`) is written in
    /// place rather than swapped for a regular file, and an open group
    /// commit does not hold the write back (#1144).
    #[cfg(unix)]
    #[tokio::test]
    async fn user_output_writes_through_links_and_devices() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real.vex.json");
        std::fs::write(&target, b"old").unwrap();
        let link = tmp.path().join("out.vex.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write_user_output(&link, b"new").await.unwrap();
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        let names: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "stage litter {names:?}");

        write_user_output(Path::new("/dev/null"), b"doc")
            .await
            .unwrap();
        use std::os::unix::fs::FileTypeExt as _;
        assert!(std::fs::metadata("/dev/null")
            .unwrap()
            .file_type()
            .is_char_device());

        let group = super::super::group_commit::GroupCommit::begin(tmp.path());
        let fresh = tmp.path().join("fresh.vex.json");
        write_user_output(&fresh, b"doc").await.unwrap();
        assert_eq!(
            std::fs::read(&fresh).unwrap(),
            b"doc",
            "written, not captured"
        );
        drop(group);
        assert_eq!(std::fs::read(&fresh).unwrap(), b"doc");
    }

    /// `--output /dev/stdout > vex.json`: the descriptor behind a `/dev` or
    /// `/proc` path is written in place even when it is a regular file, so
    /// the caller's open file keeps the bytes; a user's link to such a path
    /// is a stream too (review on #1262).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn user_output_writes_descriptor_paths_in_place() {
        use std::io::{Read as _, Seek as _};
        use std::os::fd::AsRawFd as _;
        let tmp = tempfile::tempdir().unwrap();
        let captured = tmp.path().join("captured.json");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&captured)
            .unwrap();
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        assert!(links_to_a_descriptor(&fd_path));
        write_user_output(&fd_path, b"doc").await.unwrap();
        let mut seen = String::new();
        file.rewind().unwrap();
        file.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, "doc", "the open descriptor must see the bytes");

        let link = tmp.path().join("out.vex.json");
        std::os::unix::fs::symlink(&fd_path, &link).unwrap();
        assert!(links_to_a_descriptor(&link));
        write_user_output(&link, b"doc2").await.unwrap();
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        seen.clear();
        file.rewind().unwrap();
        file.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, "doc2");
        let names = std::fs::read_dir(tmp.path()).unwrap().count();
        assert_eq!(names, 2, "no stage left beside the captured file");
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_paths_are_streams() {
        for stream in ["/dev/stdout", "/dev/stderr", "/dev/fd/1", "/proc/self/fd/1"] {
            assert!(links_to_a_descriptor(Path::new(stream)), "{stream}");
        }
        for regular in [
            "/dev/shm/vex.json",
            "/dev/null",
            "/proc/self/cwd/vex.json",
            "/proc/self/fd",
            "/proc/self/fdinfo/1",
        ] {
            assert!(!links_to_a_descriptor(Path::new(regular)), "{regular}");
        }
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("vex.json");
        std::fs::write(&file, b"{}").unwrap();
        assert!(!links_to_a_descriptor(&file));
        assert!(!links_to_a_descriptor(&tmp.path().join("missing.json")));
        let relative = tmp.path().join("rel.json");
        std::os::unix::fs::symlink("vex.json", &relative).unwrap();
        assert!(!links_to_a_descriptor(&relative));
        let looped = tmp.path().join("loop");
        std::os::unix::fs::symlink("loop", &looped).unwrap();
        assert!(!links_to_a_descriptor(&looped));
    }

    /// Windows device names and the `\\.\` namespace are written in place
    /// (Bugbot on #1262: std reports `NUL` and named pipes as files there).
    #[test]
    fn windows_device_paths_are_recognized() {
        for device in [
            "NUL",
            "nul",
            "nul.json",
            "C:\\out\\CON",
            "out/aux.vex.json",
            "COM1",
            "lpt9.txt",
            "NUL ",
            "CONOUT$",
            "\\\\.\\pipe\\vex",
            "//./COM10",
        ] {
            assert!(is_windows_device_path(Path::new(device)), "{device}");
        }
        for file in [
            "out.vex.json",
            "null.json",
            "console.json",
            "COM0",
            "COM10",
            "LPTX",
            "C:\\out\\nul-dir\\vex.json",
            "nulls/vex.json",
        ] {
            assert!(!is_windows_device_path(Path::new(file)), "{file}");
        }
    }

    /// One stage-name builder for the `utils::fs` writers and the blob
    /// cache: a dot-prefixed sibling named after the destination, unique per
    /// call.
    #[test]
    fn stage_path_is_a_unique_hidden_sibling() {
        let dest = Path::new("a").join("b").join("pkg.json");
        let one = stage_path(&dest, ".socket-stage-");
        let two = stage_path(&dest, ".socket-stage-");
        assert_ne!(one, two);
        assert_eq!(one.parent(), dest.parent());
        let name = one.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(".socket-stage-pkg.json-"), "{name}");
        let dl = stage_path(Path::new("blobs").join("abc").as_path(), ".socket-dl-");
        let dl = dl.file_name().unwrap().to_string_lossy().into_owned();
        assert!(dl.starts_with(".socket-dl-abc-"), "{dl}");
    }

    /// The post-rename parent-directory fsync is best-effort: when the
    /// parent can be traversed and written but not opened for read
    /// (mode 0o333 — the stage create, the stage write, and the rename
    /// all still work), `File::open(parent)` fails and the miss arm must
    /// swallow that failure. An otherwise fully-committed write has to
    /// return Ok, not surface the fsync-open error.
    #[cfg(unix)]
    #[tokio::test]
    async fn atomic_write_tolerates_fsync_unreadable_parent_dir() {
        use std::os::unix::fs::PermissionsExt;

        // Root bypasses directory permission bits entirely, so the 0o333
        // parent would still open for read and the miss arm would never run.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: running as root, directory perms are not enforced");
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        tokio::fs::create_dir(&dir).await.unwrap();
        let path = dir.join("f");
        tokio::fs::write(&path, b"old").await.unwrap();

        // write+exec only: creating the stage, writing it, and renaming it
        // over the target all succeed, but open(dir, O_RDONLY) for the
        // directory fsync fails with EACCES.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o333)).unwrap();

        // Anti-vacuity: prove the fsync's open really is refused under
        // 0o333 — otherwise this test would pass without ever exercising
        // the miss arm it exists to pin.
        assert!(
            std::fs::File::open(&dir).is_err(),
            "0o333 must make the parent unopenable for read on this host"
        );

        let res = atomic_write_bytes(&path, b"new").await;

        // Restore before asserting (and before TempDir drop) so the
        // read-backs and the tempdir cleanup can list the directory again.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            res.is_ok(),
            "an fsync-inaccessible parent must not fail a committed write: {res:?}"
        );
        assert_eq!(
            tokio::fs::read(&path).await.unwrap(),
            b"new",
            "the rename must have committed the new bytes"
        );
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "f")
            .collect();
        assert!(
            leftovers.is_empty(),
            "no stage files may leak on the success path, found: {leftovers:?}"
        );
    }

    /// Run `f` with `HOME`/`USERPROFILE` set to `home`/`profile`
    /// (`None` = unset), restoring both.
    fn with_home_env<T>(home: Option<&str>, profile: Option<&str>, f: impl FnOnce() -> T) -> T {
        crate::test_env::with_env(&[("HOME", home), ("USERPROFILE", profile)], f)
    }

    /// Regression: a set-but-empty `HOME` (stripped CI/container/sudo
    /// environments) must be treated as unset. Honoring `""` made
    /// `home_dir()` return an empty `PathBuf`, so every
    /// `home_dir().join(".cargo")`-style probe became a CWD-relative path
    /// and the crawlers scanned directories inside the user's project as
    /// if they were the per-user package roots.
    #[test]
    #[serial_test::serial]
    fn home_dir_treats_empty_home_as_unset() {
        assert_eq!(with_home_env(Some(""), Some(""), home_dir), None);
    }

    /// B66: with no usable home the resolver used to fall back to the
    /// literal RELATIVE path `~`, which every caller joined onto and so
    /// probed `./~/.cargo`, `./~/.nuget/packages`, … under the process
    /// working directory. A relative value is no home either.
    #[test]
    #[serial_test::serial]
    fn home_dir_never_returns_a_relative_path() {
        assert_eq!(with_home_env(None, None, home_dir), None);
        assert_eq!(with_home_env(Some("rel/home"), None, home_dir), None);
        let abs = std::env::temp_dir();
        let abs = abs.to_str().unwrap();
        assert_eq!(
            with_home_env(Some("~"), Some(abs), home_dir),
            Some(PathBuf::from(abs))
        );
        assert_eq!(
            with_home_env(Some(abs), Some("elsewhere"), home_dir),
            Some(PathBuf::from(abs))
        );
    }

    /// Regression: a failed stage write must fail the commit and leave the
    /// destination untouched. tokio's `File` runs writes on a background
    /// blocking task: `write_all` returns once the bytes are buffered (one
    /// chunk up to 2 MiB), and `sync_all`'s `complete_inflight` *stores* a
    /// background-write error back into the handle instead of returning it
    /// (tokio 1.50 `poll_complete_inflight`), after which the fsync of the
    /// never-written file succeeds. Without an explicit `flush()`, an
    /// ENOSPC/EIO/EFBIG during the stage write was therefore swallowed and
    /// the truncated stage renamed over the intact destination — silent
    /// data loss in the exact scenario the atomic writer exists to prevent.
    /// Reproduced by capping `RLIMIT_FSIZE` so the stage write dies at
    /// 256 KiB of a 1 MiB payload.
    ///
    /// The capped body runs in a CHILD PROCESS. `RLIMIT_FSIZE` (and the
    /// ignored `SIGXFSZ`) are process-wide, and `#[serial]` only serializes
    /// against other `#[serial]` tests — with the cap active in THIS
    /// process, every concurrently-running sibling test (and the libtest
    /// harness itself) that wrote a file larger than 256 KiB died with
    /// EFBIG, aborting the whole binary: observed as `cargo test
    /// --workspace` exiting 101 with ZERO failed tests and `io error when
    /// listing tests: … FileTooLarge`. The parent re-execs this test binary
    /// filtered to exactly this test with a marker env var selecting the
    /// capped body, so the blast radius is one single-test process. The
    /// payload/cap sizes cannot simply be raised out of siblings' range
    /// instead: the payload must fit tokio's single 2 MiB write chunk or
    /// `write_all` returns the error directly and the swallowed-`sync_all`
    /// path this test exists to pin is never exercised.
    ///
    /// A second case in the same capped child then triggers that direct
    /// `write_all` error on purpose — a 3 MiB payload exceeds the single
    /// 2 MiB chunk, so `write_all` has to wait on the in-flight first chunk
    /// and returns its EFBIG synchronously — pinning the `write_all`
    /// cleanup arm (remove stage, propagate error) as well.
    #[cfg(unix)]
    #[tokio::test]
    async fn atomic_write_failed_stage_write_errors_and_keeps_target() {
        const CHILD_ENV: &str = "SOCKET_PATCH_CORE_TEST_FSIZE_CHILD";
        const TEST_NAME: &str =
            "utils::fs::tests::atomic_write_failed_stage_write_errors_and_keeps_target";
        if std::env::var_os(CHILD_ENV).is_none() {
            let exe = std::env::current_exe().expect("test binary path must resolve");
            let output = std::process::Command::new(exe)
                .args([TEST_NAME, "--exact", "--test-threads=1", "--nocapture"])
                .env(CHILD_ENV, "1")
                .output()
                .expect("the capped child test process must spawn");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "the capped child run failed:\nstdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stderr),
            );
            // Anti-vacuity: a renamed test would make the `--exact` filter
            // match nothing and the child exit 0 having proven nothing.
            assert!(
                stdout.contains("1 passed"),
                "the child run must execute exactly this test — filter drift \
                 after a rename? child stdout:\n{stdout}"
            );
            return;
        }

        struct FsizeGuard {
            prev: libc::rlimit,
            prev_handler: libc::sighandler_t,
        }
        impl Drop for FsizeGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::setrlimit(libc::RLIMIT_FSIZE, &self.prev);
                    libc::signal(libc::SIGXFSZ, self.prev_handler);
                }
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("target.json");
        tokio::fs::write(&path, b"old").await.unwrap();

        // Exceeding RLIMIT_FSIZE delivers SIGXFSZ (default: kill); ignore it
        // so the write fails with EFBIG instead. Guard restores both.
        let guard = unsafe {
            let mut prev = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut prev), 0);
            let prev_handler = libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let capped = libc::rlimit {
                rlim_cur: 256 * 1024,
                rlim_max: prev.rlim_max,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &capped), 0);
            FsizeGuard { prev, prev_handler }
        };

        // 1 MiB, then 3 MiB: both past the 256 KiB cap, so the stage's
        // `write_all` hits EFBIG (the sizes predate the blocking core, when
        // they split tokio's buffered-write and flush error arms).
        let big = vec![0xABu8; 1024 * 1024];
        let res = atomic_write_bytes(&path, &big).await;

        let res_write_all = atomic_write_bytes(&path, &vec![0xCDu8; 3 * 1024 * 1024]).await;
        drop(guard);

        assert!(
            res.is_err(),
            "a failed stage write must surface as an error"
        );
        assert!(
            res_write_all.is_err(),
            "a stage write failing inside write_all itself must surface as an error"
        );
        assert_eq!(
            tokio::fs::read(&path).await.unwrap(),
            b"old",
            "the destination must keep its old bytes when the stage write fails"
        );
        let leftovers: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "target.json")
            .collect();
        assert!(
            leftovers.is_empty(),
            "the failed stage file must be removed, found: {leftovers:?}"
        );
    }

    /// `entry_file_type` is the symlink-aware counterpart: it reports
    /// the link itself (`is_symlink`), never the resolved target.
    #[cfg(unix)]
    #[tokio::test]
    async fn entry_file_type_does_not_follow_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real_dir");
        tokio::fs::create_dir(&target).await.unwrap();
        tokio::fs::symlink(&target, tmp.path().join("link_to_dir"))
            .await
            .unwrap();

        let entries = list_dir_entries(tmp.path()).await;
        let link = entries
            .into_iter()
            .find(|e| e.file_name().to_string_lossy() == "link_to_dir")
            .expect("symlink entry present");
        let ft = entry_file_type(&link).await.expect("file_type available");
        assert!(
            ft.is_symlink(),
            "entry_file_type must surface the link kind"
        );
        assert!(!ft.is_dir(), "entry_file_type must not resolve the target");
    }

    /// `read_regular_to_string_sync` keeps the error kinds its callers
    /// classify on (absent vs. unreadable vs. undecodable) and follows a
    /// symlink to a regular file like the async reader.
    #[test]
    fn read_regular_to_string_sync_classifies_like_the_async_reader() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = read_regular_to_string_sync(&tmp.path().join("absent")).unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        let dir = read_regular_to_string_sync(tmp.path()).unwrap_err();
        // Unix opens a directory read-only and the fstat check classifies it;
        // Windows' CreateFileW refuses the open outright with
        // ERROR_ACCESS_DENIED (PermissionDenied). Either way it is an error
        // the callers skip, never a wedge.
        #[cfg(unix)]
        assert_eq!(dir.kind(), std::io::ErrorKind::InvalidInput, "{dir}");
        #[cfg(not(unix))]
        assert!(
            matches!(
                dir.kind(),
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::PermissionDenied
            ),
            "{dir}"
        );
        let file = tmp.path().join("ok.txt");
        std::fs::write(&file, "packages:\n").unwrap();
        assert_eq!(read_regular_to_string_sync(&file).unwrap(), "packages:\n");
        let invalid = tmp.path().join("bad.txt");
        std::fs::write(&invalid, b"\xff\xfe").unwrap();
        let err = read_regular_to_string_sync(&invalid).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            err.to_string(),
            std::fs::read_to_string(&invalid).unwrap_err().to_string()
        );
        #[cfg(unix)]
        {
            let link = tmp.path().join("link.txt");
            std::os::unix::fs::symlink("ok.txt", &link).unwrap();
            assert_eq!(read_regular_to_string_sync(&link).unwrap(), "packages:\n");
        }
    }

    /// A FIFO at the path must fail fast (`InvalidInput`), never block in
    /// open(2) waiting for a writer.
    #[cfg(unix)]
    #[test]
    fn read_regular_to_string_sync_rejects_a_fifo_without_blocking() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("pnpm-workspace.yaml");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let probe = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_regular_to_string_sync(&probe).map_err(|e| e.kind()));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(result) => assert_eq!(result, Err(std::io::ErrorKind::InvalidInput)),
            Err(_) => {
                // Release the wedged opener so the suite can fail cleanly.
                let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
                panic!("the sync reader wedged in open(2) on a FIFO");
            }
        }
    }

    #[test]
    fn an_unrepresentable_file_length_is_a_read_error() {
        // Too large for a Vec on this target, without creating a large file.
        for len in [isize::MAX as u64 + 1, u64::MAX] {
            assert_eq!(
                file_buffer(len).unwrap_err().kind(),
                std::io::ErrorKind::OutOfMemory
            );
        }
    }

    /// The bytes twin returns a binary file VERBATIM (no UTF-8 decode, so
    /// bytes that would be `InvalidData` for the string reader are fine),
    /// keeps `NotFound` for an absent path and classifies a directory like
    /// the string reader.
    #[test]
    fn read_regular_to_bytes_sync_returns_binary_verbatim_and_classifies_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = read_regular_to_bytes_sync(&tmp.path().join("absent")).unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        let dir = read_regular_to_bytes_sync(tmp.path()).unwrap_err();
        #[cfg(unix)]
        assert_eq!(dir.kind(), std::io::ErrorKind::InvalidInput, "{dir}");
        #[cfg(not(unix))]
        assert!(
            matches!(
                dir.kind(),
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::PermissionDenied
            ),
            "{dir}"
        );
        let lockb = tmp.path().join("bun.lockb");
        let bytes: Vec<u8> = vec![0x00, 0xff, 0xfe, b'b', b'u', b'n', 0x00, 0x80];
        std::fs::write(&lockb, &bytes).unwrap();
        assert_eq!(read_regular_to_bytes_sync(&lockb).unwrap(), bytes);
        #[cfg(unix)]
        {
            let link = tmp.path().join("link.lockb");
            std::os::unix::fs::symlink("bun.lockb", &link).unwrap();
            assert_eq!(read_regular_to_bytes_sync(&link).unwrap(), bytes);
        }
    }

    /// A FIFO squatting `bun.lockb` must fail fast (`InvalidInput`), never
    /// block in open(2): binary discovery and patching must reject a
    /// non-regular lockfile without waiting for another process to write it.
    #[cfg(unix)]
    #[test]
    fn read_regular_to_bytes_sync_rejects_a_fifo_without_blocking() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("bun.lockb");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let probe = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_regular_to_bytes_sync(&probe).map_err(|e| e.kind()));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(result) => assert_eq!(result, Err(std::io::ErrorKind::InvalidInput)),
            Err(_) => {
                // Release the wedged opener so the suite can fail cleanly.
                let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
                panic!("the sync bytes reader wedged in open(2) on a FIFO");
            }
        }
    }

    /// `first_symlink` reports the first LINK in iteration order, treats
    /// absent paths (files a rewrite would create) as non-links and does not
    /// follow the link to judge its target.
    #[cfg(unix)]
    #[tokio::test]
    async fn first_symlink_reports_links_in_caller_order() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("package-lock.json"), "{}").unwrap();
        std::fs::write(tmp.path().join("real.lock"), "x").unwrap();
        std::os::unix::fs::symlink("real.lock", tmp.path().join("uv.lock")).unwrap();
        std::os::unix::fs::symlink("missing", tmp.path().join("dangling.lock")).unwrap();
        assert_eq!(
            first_symlink(
                tmp.path(),
                ["package-lock.json", "pnpm-workspace.yaml", "real.lock"]
            )
            .await,
            None
        );
        assert_eq!(
            first_symlink(
                tmp.path(),
                ["package-lock.json", "uv.lock", "dangling.lock"]
            )
            .await,
            Some("uv.lock")
        );
        assert_eq!(
            first_symlink(tmp.path(), ["dangling.lock", "uv.lock"]).await,
            Some("dangling.lock"),
            "a dangling link is still a link the rename would replace"
        );
    }

    /// `remove_link` deletes the link and never its target; a real file or
    /// directory in its place is refused and kept.
    #[cfg(unix)]
    #[tokio::test]
    async fn remove_link_removes_only_links() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("store/pkg");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join("index.js"), b"x").await.unwrap();
        let file = tmp.path().join("file.txt");
        tokio::fs::write(&file, b"y").await.unwrap();

        let dir_link = tmp.path().join("dir_link");
        tokio::fs::symlink("store/pkg", &dir_link).await.unwrap();
        let file_link = tmp.path().join("file_link");
        tokio::fs::symlink(&file, &file_link).await.unwrap();
        let dangling = tmp.path().join("dangling");
        tokio::fs::symlink(tmp.path().join("absent"), &dangling)
            .await
            .unwrap();

        for link in [&dir_link, &file_link, &dangling] {
            remove_link(link).await.unwrap();
            assert!(tokio::fs::symlink_metadata(link).await.is_err(), "{link:?}");
        }
        assert_eq!(tokio::fs::read(dir.join("index.js")).await.unwrap(), b"x");
        assert_eq!(tokio::fs::read(&file).await.unwrap(), b"y");

        for real in [&dir, &file] {
            let err = remove_link(real).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{real:?}");
            assert!(tokio::fs::symlink_metadata(real).await.is_ok(), "{real:?}");
        }
        let err = remove_link(&tmp.path().join("absent")).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    /// Windows link shapes vlt produces: junctions (absolute targets, vlt
    /// >= 1.0.0-rc.22 and pnpm) and directory symlinks (older vlt). Both
    /// read as links through `entry_file_type` and `symlink_metadata`, are
    /// followed by `is_dir`, report their target through `read_link`, and
    /// `remove_link` deletes them while the target survives.
    #[cfg(windows)]
    async fn assert_windows_dir_link(tmp: &Path, link: &Path, target: &Path) {
        let entry = list_dir_entries(tmp)
            .await
            .into_iter()
            .find(|e| e.path() == link)
            .expect("link entry listed");
        let ft = entry_file_type(&entry).await.expect("file_type available");
        assert!(ft.is_symlink() && !ft.is_dir(), "{link:?}");
        assert!(is_dir(link).await, "is_dir follows the link");
        let meta = tokio::fs::symlink_metadata(link).await.unwrap();
        assert!(meta.file_type().is_symlink() && !meta.is_dir());

        let read = std::fs::read_link(link).unwrap();
        let resolved = if read.is_absolute() {
            read
        } else {
            link.parent().unwrap().join(read)
        };
        assert_eq!(
            std::fs::canonicalize(resolved).unwrap(),
            std::fs::canonicalize(target).unwrap()
        );
        assert_eq!(
            std::fs::canonicalize(link).unwrap(),
            std::fs::canonicalize(target).unwrap()
        );

        remove_link(link).await.unwrap();
        assert!(tokio::fs::symlink_metadata(link).await.is_err());
        assert_eq!(
            tokio::fs::read(target.join("package.json")).await.unwrap(),
            b"{}"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_junction_is_a_link_and_remove_link_keeps_target() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("store").join("pkg");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("package.json"), b"{}").unwrap();
        let link = tmp.path().join("junction");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        assert!(
            std::fs::read_link(&link).unwrap().is_absolute(),
            "junction targets are absolute"
        );
        assert_windows_dir_link(tmp.path(), &link, &target).await;

        std::fs::remove_dir_all(tmp.path().join("store")).unwrap();
        assert!(!tmp.path().join("store").exists());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_dir_symlink_is_a_link_and_remove_link_keeps_target() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("store").join("pkg");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("package.json"), b"{}").unwrap();
        let link = tmp.path().join("dir_symlink");
        std::os::windows::fs::symlink_dir(&target, &link).unwrap();
        assert_windows_dir_link(tmp.path(), &link, &target).await;
    }

    /// `remove_dir_all` on a tree holding a junction removes the junction
    /// without traversing into its target (what deleting a vlt store entry
    /// relies on).
    #[cfg(windows)]
    #[test]
    fn windows_remove_dir_all_does_not_follow_junctions() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("sibling").join("pkg");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("package.json"), b"{}").unwrap();
        let entry_nm = tmp.path().join("entry").join("node_modules");
        std::fs::create_dir_all(&entry_nm).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(entry_nm.join("pkg"))
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        std::fs::remove_dir_all(tmp.path().join("entry")).unwrap();
        assert_eq!(std::fs::read(target.join("package.json")).unwrap(), b"{}");
    }
}
