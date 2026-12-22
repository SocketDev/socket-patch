use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::hash::git_sha256::compute_git_sha256_from_bytes;
use crate::manifest::schema::{FileMode, PatchFileInfo};
use crate::patch::file_hash::compute_file_git_sha256;
use crate::utils::fs::read_regular_to_bytes;

/// Status of a file patch verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStatus {
    /// File is ready to be patched (current hash matches beforeHash).
    Ready,
    /// File is already in the patched state (current hash matches afterHash).
    AlreadyPatched,
    /// File hash does not match either beforeHash or afterHash.
    HashMismatch,
    /// File was not found on disk.
    NotFound,
    /// The file holds content its entry describes (it would otherwise be
    /// `Ready` or `AlreadyPatched`), but the entry's `mode` is one this
    /// release cannot read ([`FileMode::is_readable`]): the file can be
    /// neither patched nor judged patched. No policy overrides it.
    UnreadableMode,
}

/// Result of verifying whether a single file can be patched.
#[derive(Debug, Clone)]
pub struct VerifyResult {
    pub file: String,
    pub status: VerifyStatus,
    pub message: Option<String>,
    pub current_hash: Option<String>,
    pub expected_hash: Option<String>,
    pub target_hash: Option<String>,
    /// `Ready` for the file's permission bits alone: it holds the patched
    /// content, with a group-write or other-write bit its entry's `mode`
    /// does not grant. Patching it replaces the file with the bytes it has.
    pub permissions_only: bool,
}

/// How the apply pipeline treats a file whose on-disk content matches
/// NEITHER `beforeHash` nor `afterHash` (and a pre-existing file that is
/// missing).
///
/// Mismatch tolerance is safe content-wise in every mode: the blob
/// source verifies its bytes hash to exactly `afterHash` BEFORE any
/// write — a tolerated mismatch is overwritten with the verified patched
/// content or fails, never silently corrupted. What tolerance can do is
/// discard local modifications to the dependency file, which is why
/// `Strict` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchPolicy {
    /// Explicitly permitted: a beforeHash mismatch is overwritten with the verified
    /// patched content and surfaced as a warning (the promoted
    /// [`VerifyResult`] keeps `expected_hash`/`current_hash`, which is
    /// how callers detect and report it). A MISSING pre-existing file is
    /// still a hard error.
    Warn,
    /// A beforeHash mismatch is a hard error (`--strict`).
    Strict,
    /// [`MismatchPolicy::Strict`], except content a Socket patch wrote
    /// earlier is overwritten like [`MismatchPolicy::Warn`]: a file whose
    /// hash names a stored blob (`.socket/blobs/<afterHash>`, or an intact
    /// entry of the legacy `.socket/blob/`) holds another Socket patch's
    /// output, as after an update from one patch to a newer one for the
    /// same release, so no local change is lost (the CLI default).
    SocketContent,
    /// [`MismatchPolicy::Warn`] PLUS missing pre-existing files are
    /// skipped instead of failing (`--force`).
    Force,
}

/// Which patch source actually wrote the patched bytes for a file.
///
/// Per-file blobs are the only source since v5 removed the diff download
/// path; the type stays so the `appliedVia` JSON key keeps its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppliedVia {
    /// Bytes came from a per-file blob (`.socket/blobs/` or the in-memory
    /// overlay).
    Blob,
    /// The file already held the patched bytes; the patch cleared the
    /// write bits its entry's `mode` does not grant.
    Permissions,
}

impl AppliedVia {
    /// Short lowercase tag, suitable for JSON and human output.
    pub fn as_tag(&self) -> &'static str {
        match self {
            AppliedVia::Blob => "blob",
            AppliedVia::Permissions => "permissions",
        }
    }
}

/// Patch sources the apply pipeline may use to obtain patched bytes.
///
/// `blobs_path` is always required; `mem_blobs` is consulted first.
#[derive(Debug, Clone, Copy)]
pub struct PatchSources<'a> {
    /// The blob directory: `.socket/blobs`, or a staged mirror of it.
    pub blobs_path: &'a Path,
    /// In-memory blob overlay (`afterHash` → patched bytes), consulted
    /// BEFORE the on-disk blob dir. The vendor flows stage their patch
    /// content here so vendoring writes no `.socket/blobs` entries and no
    /// temporary files — the bytes live only for the run.
    pub mem_blobs: Option<&'a HashMap<String, Vec<u8>>>,
}

impl<'a> PatchSources<'a> {
    /// The legacy blob folder that goes with `blobs_path`: its sibling
    /// [`LEGACY_BLOBS_DIR`], as `.socket/blob` is to `.socket/blobs`.
    /// `None` unless `blobs_path` is a directory named `blobs`, so a
    /// caller that keeps its blobs in a bare temporary directory is never
    /// answered from whatever sits beside that. A caller that stages
    /// `blobs_path` elsewhere mirrors the folder beside it.
    ///
    /// Patched bytes are never read through this path (the caller hands
    /// those over in `mem_blobs`); it only tells whether a file holds
    /// what an earlier patch wrote (`is_socket_content`).
    ///
    /// [`LEGACY_BLOBS_DIR`]: crate::api::blob_fetcher::LEGACY_BLOBS_DIR
    fn legacy_blobs_path(&self) -> Option<PathBuf> {
        (self.blobs_path.file_name()? == "blobs").then(|| {
            self.blobs_path
                .with_file_name(crate::api::blob_fetcher::LEGACY_BLOBS_DIR)
        })
    }

    /// Construct a `PatchSources` that only knows about the on-disk
    /// per-file blob directory. All remaining callers are same-crate
    /// tests, hence the `cfg(test)` gate.
    #[cfg(test)]
    pub(crate) fn blobs_only(blobs_path: &'a Path) -> Self {
        Self {
            blobs_path,
            mem_blobs: None,
        }
    }
}

/// Why a package's patch did not apply: a stable code for the `cause` of
/// a failed `--json` event and the `code` its telemetry reports. Never
/// carries a name, path or version.
///
/// [`Unclassified`](Self::Unclassified) is a failure whose path sets no
/// cause, kept as its own value so that share can be measured and the
/// path named. New causes may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyFailureCause {
    /// A file matches neither the patch's original nor its patched hash:
    /// a different build of the version, or a local edit.
    HashMismatch,
    /// A file the patch changes is not in the installed copy.
    FileNotFound,
    /// The patch names a path outside the package directory.
    UnsafePath,
    /// The copy is in a store other projects share (pnpm's global virtual
    /// store, PDM's cache): patching it would patch them too.
    SharedStore,
    /// A conda build of the package the patch cannot be applied to.
    CondaBuild,
    /// The patched content is not in the blob store and could not be read.
    BlobMissing,
    /// A blob's content does not hash to its name.
    BlobCorrupt,
    /// Staging or committing a file failed (permissions, disk, a lock).
    WriteFailed,
    /// An ecosystem's checksum or metadata files could not be brought in
    /// line with the patched files.
    SidecarFailed,
    /// No release variant in the manifest matches the installed one (a
    /// wheel, platform gem or Maven classifier).
    NoMatchingVariant,
    /// A failure under a stable code of its own: a refusal before writing
    /// (a Gradle build that verifies dependencies, a native gem that cannot
    /// be rebuilt here, …) or a native rebuild that failed.
    Coded(&'static str),
    /// A failure on a path that sets no cause.
    Unclassified,
}

impl ApplyFailureCause {
    /// The code: snake_case, the names `apply --check` uses for the same
    /// states where it has one (`hash_mismatch`, `file_not_found`,
    /// `no_matching_variant`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HashMismatch => "hash_mismatch",
            Self::FileNotFound => "file_not_found",
            Self::UnsafePath => "unsafe_path",
            Self::SharedStore => "shared_store",
            Self::CondaBuild => "conda_build",
            Self::BlobMissing => "blob_missing",
            Self::BlobCorrupt => "blob_corrupt",
            Self::WriteFailed => "write_failed",
            Self::SidecarFailed => "sidecar_failed",
            Self::NoMatchingVariant => "no_matching_variant",
            Self::Coded(code) => code,
            Self::Unclassified => "unclassified",
        }
    }
}

/// Result of applying patches to a single package.
#[derive(Debug, Clone)]
pub struct ApplyResult {
    pub package_key: String,
    pub package_path: String,
    pub success: bool,
    pub files_verified: Vec<VerifyResult>,
    pub files_patched: Vec<String>,
    /// Per-file record of which source produced the patched bytes. Only
    /// populated for files in `files_patched`.
    pub applied_via: HashMap<String, AppliedVia>,
    /// Why the package failed (`success == false`). On a SUCCESSFUL result
    /// it is an advisory instead: files skipped under `--force`, or a
    /// post-write ownership restore the caller was not privileged to make
    /// (the bytes ARE patched — see `apply_file_patch_at`).
    pub error: Option<String>,
    /// Ecosystem sidecar fixup outcome — a typed
    /// [`SidecarRecord`](crate::patch::sidecars::SidecarRecord) carrying
    /// per-file actions (rewritten / deleted / created) and an
    /// optional structured advisory. `None` when no sidecar
    /// applied (e.g. npm) or when no files were patched.
    ///
    /// Surfaced in the CLI JSON envelope under
    /// `Envelope.sidecars[]` (top-level, not per-event).
    pub sidecar: Option<crate::patch::sidecars::SidecarRecord>,
    /// Why the package failed, set by the path that failed it. Read it
    /// through [`ApplyResult::failure_cause`], which names a failure that
    /// set none.
    pub cause: Option<ApplyFailureCause>,
}

impl ApplyResult {
    fn new(package_key: &str, pkg_path: &Path) -> Self {
        Self {
            package_key: package_key.to_string(),
            package_path: pkg_path.display().to_string(),
            success: false,
            files_verified: Vec::new(),
            files_patched: Vec::new(),
            applied_via: HashMap::new(),
            error: None,
            sidecar: None,
            cause: None,
        }
    }

    /// Why this package failed; `None` when it did not. A failure that set
    /// no cause is [`ApplyFailureCause::Unclassified`]: it is never guessed
    /// from `files_verified`, which a later step (a rebuild, a `--force`
    /// skip) can leave describing something other than what failed.
    pub fn failure_cause(&self) -> Option<ApplyFailureCause> {
        (!self.success).then(|| self.cause.unwrap_or(ApplyFailureCause::Unclassified))
    }

    /// Fail the result with `cause` and `error`.
    fn fail(&mut self, cause: ApplyFailureCause, error: String) {
        self.success = false;
        self.cause = Some(cause);
        self.error = Some(error);
    }
}

/// A patch's files in file-name order: the verify and write loops walk
/// this, not the `HashMap`, so the file named in a "Cannot apply patch"
/// error (the first one that fails) and every per-file list are the same
/// on every run.
pub(crate) fn files_in_order(
    files: &HashMap<String, PatchFileInfo>,
) -> Vec<(&String, &PatchFileInfo)> {
    let mut ordered: Vec<_> = files.iter().collect();
    ordered.sort_unstable_by(|a, b| a.0.cmp(b.0));
    ordered
}

/// Normalize file path by removing the "package/" prefix if present.
/// Patch files come from the API with paths like "package/lib/file.js"
/// but we need relative paths like "lib/file.js" for the actual package directory.
pub(crate) fn normalize_file_path(file_name: &str) -> &str {
    const PACKAGE_PREFIX: &str = "package/";
    if let Some(stripped) = file_name.strip_prefix(PACKAGE_PREFIX) {
        stripped
    } else {
        file_name
    }
}

/// True if a (post-`normalize_file_path`) manifest key is a safe relative path
/// that stays inside the package directory when joined to it.
///
/// SECURITY: manifest file keys come from a committed `.socket/manifest.json`,
/// which a CI `apply` step applies without explicit user action. An
/// unvalidated key like `../../home/u/.bashrc` or `/etc/cron.d/x` would let a
/// poisoned manifest write OUTSIDE site-packages (arbitrary-file write → code
/// execution) via `pkg_path.join(key)` — `Path::join` discards the base on an
/// absolute key, and `..` components walk out. We reject anything that isn't a
/// plain relative path (no absolute/root/prefix components, no `..`, no NUL).
pub(crate) fn is_safe_relative_subpath(normalized: &str) -> bool {
    use std::path::Component;
    if normalized.is_empty() || normalized.contains('\0') {
        return false;
    }
    let path = Path::new(normalized);
    if path.is_absolute() {
        return false;
    }
    path.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// The path the manifest key `file_name` names in the package at
/// `pkg_path`, and the package directory's real path: `Err` when the key
/// escapes the package or names a `.git` directory, or when the entry
/// would land outside the package's real directory or in a `.git`
/// directory through a link ([`ensure_entry_within`]).
///
/// [`ensure_entry_within`]: crate::utils::containment::ensure_entry_within
fn checked_dest(
    pkg_path: &Path,
    file_name: &str,
    action: &str,
) -> std::io::Result<(PathBuf, PathBuf)> {
    let normalized = normalize_file_path(file_name);
    if !is_safe_relative_subpath(normalized) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Unsafe patch path (escapes package directory): {file_name}"),
        ));
    }
    if crate::utils::containment::in_git_dir(Path::new(normalized)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Unsafe patch path (inside a .git directory): {file_name}"),
        ));
    }
    let root = std::fs::canonicalize(pkg_path)?;
    let dest = pkg_path.join(normalized);
    crate::utils::containment::ensure_entry_within(&root, &dest, action)?;
    Ok((dest, root))
}

/// True when an open/stat error means the path resolves to no entry:
/// `NotFound`, or `NotADirectory` (a component of the path is a regular
/// file — the same "not there" a plain `metadata` probe reports).
pub(crate) fn is_missing_path(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// A blob hash must be a 64-char hex SHA-256 — the only shape the CLI ever
/// writes under `.socket/blobs/`. Enforced wherever a manifest or API hash
/// becomes a filesystem path component: anything else (`../../x`, an
/// absolute path) would escape the blobs directory via `Path::join`. `pub`
/// so the CLI's download-side gates share the one definition.
pub fn is_valid_blob_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The group-write and other-write bits the file at `path` has and `mode`
/// (a patch entry's, see [`FileMode`]) does not grant: `0` for an entry
/// without a mode, for a file that cannot be read, and off Unix, where a
/// file has no such bits.
pub(crate) async fn excess_write_bits(path: &Path, mode: Option<&FileMode>) -> u32 {
    let Some(mode) = mode else {
        return 0;
    };
    match tokio::fs::metadata(path).await {
        Ok(meta) => mode_excess(&meta, mode),
        Err(_) => 0,
    }
}

/// The permissions of a file with `meta` less the write bits `mode` does
/// not grant; `None` when it has none of them (and off Unix).
#[cfg_attr(not(unix), allow(unused_variables))]
fn without_excess_write_bits(
    meta: &std::fs::Metadata,
    mode: &FileMode,
) -> Option<std::fs::Permissions> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let held = meta.permissions().mode();
        let excess = mode.excess_write_bits(held);
        (excess != 0).then(|| std::fs::Permissions::from_mode(held & !excess))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// [`excess_write_bits`] of a file's metadata.
#[cfg_attr(not(unix), allow(unused_variables))]
pub(crate) fn mode_excess(meta: &std::fs::Metadata, mode: &FileMode) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        mode.excess_write_bits(meta.permissions().mode())
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// The failure code of a patch with a file entry whose `mode` this release
/// cannot read ([`VerifyStatus::UnreadableMode`]).
pub const UNREADABLE_FILE_MODE: &str = "unreadable_file_mode";

/// `files` with no entry's `mode`: the record as a copy takes it that is
/// judged and written by its content alone (a copy conda built, a local Go
/// patch copy). A record without a `mode` is returned as it is.
pub fn without_modes(
    files: &HashMap<String, PatchFileInfo>,
) -> Cow<'_, HashMap<String, PatchFileInfo>> {
    if files.values().all(|info| info.mode.is_none()) {
        return Cow::Borrowed(files);
    }
    Cow::Owned(
        files
            .iter()
            .map(|(name, info)| {
                let info = PatchFileInfo {
                    mode: None,
                    ..info.clone()
                };
                (name.clone(), info)
            })
            .collect(),
    )
}

/// The entry of `files` whose `mode` this release cannot read
/// ([`FileMode::is_readable`]), the first by file name when there are
/// several. A record with one is never written in place.
pub(crate) fn unreadable_mode_entry(
    files: &HashMap<String, PatchFileInfo>,
) -> Option<(&String, &FileMode)> {
    files
        .iter()
        .filter_map(|(name, info)| {
            let mode = info.mode.as_ref().filter(|mode| !mode.is_readable())?;
            Some((name, mode))
        })
        .min_by(|(a, _), (b, _)| a.cmp(b))
}

/// Whether `files` has an entry whose `mode` this release cannot read: a
/// record that is refused whole, never applied in part.
pub fn has_unreadable_mode(files: &HashMap<String, PatchFileInfo>) -> bool {
    unreadable_mode_entry(files).is_some()
}

/// What [`verify_file_patch`] says of a file whose entry has a `mode` this
/// release cannot read.
pub(crate) fn unreadable_mode_message(mode: &FileMode) -> String {
    format!(
        "its file mode {mode} is not one this release of socket-patch can read \
         (a mode is spelled like \"0644\"); a newer release may read it"
    )
}

/// A boxed [`VerifyResult`] future: what [`verify_file_patch`] and
/// [`verify_file_content`] return. Boxed by plain functions, so a caller's
/// poll frame holds a pointer and not the verification's own future: the
/// deepest commands run close to a 2 MiB thread stack in a debug build.
pub type VerifyFuture<'a> = futures_util::future::BoxFuture<'a, VerifyResult>;

/// Verify a single file can be patched: its content, and for an entry
/// with a `mode` its permission bits (a file holding the patched bytes
/// under a write bit the mode does not grant is `Ready`, with
/// [`VerifyResult::permissions_only`] set). A file that would be `Ready`
/// or `AlreadyPatched` under a `mode` this release cannot read is
/// [`VerifyStatus::UnreadableMode`] instead.
///
/// An entry without a `mode` is verified by [`verify_file_content`]'s
/// code and nothing else.
pub fn verify_file_patch<'a>(
    pkg_path: &'a Path,
    file_name: &'a str,
    file_info: &'a PatchFileInfo,
) -> VerifyFuture<'a> {
    match file_info.mode.as_ref() {
        None => Box::pin(verify_content(pkg_path, file_name, file_info)),
        Some(mode) => Box::pin(verify_content_and_mode(
            pkg_path, file_name, file_info, mode,
        )),
    }
}

/// [`verify_file_patch`] by the file's content alone, whatever `mode` its
/// entry has: for a copy this tool wrote itself and git may have checked
/// out since (a vendored artifact), and for a hosted install, whose
/// permission bits are the archive's and the umask's, never the upstream
/// package's.
pub fn verify_file_content<'a>(
    pkg_path: &'a Path,
    file_name: &'a str,
    file_info: &'a PatchFileInfo,
) -> VerifyFuture<'a> {
    Box::pin(verify_content(pkg_path, file_name, file_info))
}

/// [`verify_content`], then the entry's `mode` over a file whose content
/// is one the entry describes.
async fn verify_content_and_mode(
    pkg_path: &Path,
    file_name: &str,
    file_info: &PatchFileInfo,
    mode: &FileMode,
) -> VerifyResult {
    let mut result = verify_content(pkg_path, file_name, file_info).await;
    if !matches!(
        result.status,
        VerifyStatus::Ready | VerifyStatus::AlreadyPatched
    ) {
        return result;
    }
    // Such a file cannot be judged under a mode this release cannot read.
    if !mode.is_readable() {
        result.status = VerifyStatus::UnreadableMode;
        result.message = Some(unreadable_mode_message(mode));
        return result;
    }
    // An entry with a `mode` is patched by its permission bits too: the
    // patched bytes under a write bit the mode does not grant are still to
    // patch, and patching them changes the bits alone.
    if result.status == VerifyStatus::AlreadyPatched {
        let path = pkg_path.join(normalize_file_path(file_name));
        if excess_write_bits(&path, Some(mode)).await != 0 {
            result.status = VerifyStatus::Ready;
            result.target_hash = Some(file_info.after_hash.clone());
            result.permissions_only = true;
        }
    }
    result
}

/// The file's content against the entry's hashes: `Ready`,
/// `AlreadyPatched`, `HashMismatch` or `NotFound`. It never reads the
/// entry's `mode` or the file's permission bits.
async fn verify_content(
    pkg_path: &Path,
    file_name: &str,
    file_info: &PatchFileInfo,
) -> VerifyResult {
    let normalized = normalize_file_path(file_name);
    // SECURITY: never resolve a key that escapes the package directory.
    if !is_safe_relative_subpath(normalized) {
        return VerifyResult {
            file: file_name.to_string(),
            status: VerifyStatus::NotFound,
            message: Some("Unsafe patch path (escapes package directory)".to_string()),
            current_hash: None,
            expected_hash: None,
            target_hash: None,
            permissions_only: false,
        };
    }
    let filepath = pkg_path.join(normalized);

    let is_new_file = file_info.before_hash.is_empty();

    // Hash the file straight away — the opener's own NotFound is the
    // existence probe (a separate `metadata` first would stat every
    // verified file twice).
    let current_hash = match compute_file_git_sha256(&filepath).await {
        Ok(h) => h,
        Err(e) if is_missing_path(&e) => {
            // New files (empty beforeHash) are expected to not exist yet.
            if is_new_file {
                return VerifyResult {
                    file: file_name.to_string(),
                    status: VerifyStatus::Ready,
                    message: None,
                    current_hash: None,
                    expected_hash: None,
                    target_hash: Some(file_info.after_hash.clone()),
                    permissions_only: false,
                };
            }
            return VerifyResult {
                file: file_name.to_string(),
                status: VerifyStatus::NotFound,
                message: Some("File not found".to_string()),
                current_hash: None,
                expected_hash: None,
                target_hash: None,
                permissions_only: false,
            };
        }
        Err(e) => {
            return VerifyResult {
                file: file_name.to_string(),
                status: VerifyStatus::NotFound,
                message: Some(format!("Failed to hash file: {}", e)),
                current_hash: None,
                expected_hash: None,
                target_hash: None,
                permissions_only: false,
            };
        }
    };

    // npm installs a CRLF-shebang `bin` with an LF shebang (see
    // `npm_bin`): hash the content it came from too, once, when the raw
    // bytes match neither side.
    let source_hash = if current_hash == file_info.after_hash
        || (!is_new_file && current_hash == file_info.before_hash)
    {
        None
    } else {
        crate::patch::npm_bin::source_hash(&filepath).await
    };

    // Check if already patched
    if current_hash == file_info.after_hash
        || source_hash.as_deref() == Some(file_info.after_hash.as_str())
    {
        return VerifyResult {
            file: file_name.to_string(),
            status: VerifyStatus::AlreadyPatched,
            message: None,
            current_hash: Some(current_hash),
            expected_hash: None,
            target_hash: None,
            permissions_only: false,
        };
    }

    // New files (empty beforeHash) with existing content that doesn't match
    // afterHash: treat as Ready (force overwrite).
    if is_new_file {
        return VerifyResult {
            file: file_name.to_string(),
            status: VerifyStatus::Ready,
            message: None,
            current_hash: Some(current_hash),
            expected_hash: None,
            target_hash: Some(file_info.after_hash.clone()),
            permissions_only: false,
        };
    }

    // Check if matches expected before hash (or npm's form of it).
    if current_hash != file_info.before_hash
        && source_hash.as_deref() != Some(file_info.before_hash.as_str())
    {
        return VerifyResult {
            file: file_name.to_string(),
            status: VerifyStatus::HashMismatch,
            message: Some("File hash does not match expected value".to_string()),
            current_hash: Some(current_hash),
            expected_hash: Some(file_info.before_hash.clone()),
            target_hash: Some(file_info.after_hash.clone()),
            permissions_only: false,
        };
    }

    VerifyResult {
        file: file_name.to_string(),
        status: VerifyStatus::Ready,
        message: None,
        current_hash: Some(current_hash),
        expected_hash: None,
        target_hash: Some(file_info.after_hash.clone()),
        permissions_only: false,
    }
}

/// Select the single variant whose installed bytes match the on-disk
/// distribution — i.e. the "minimally required" release for this
/// environment.
///
/// A package@version may resolve to several patch variants (PyPI
/// `?artifact_id=...` releases, one per wheel/sdist). Only one
/// distribution is ever installed in a given environment, so only one
/// variant can apply. This mirrors the representative-file hash check
/// the apply pipeline uses: a variant matches when its representative
/// patched file is not in a [`VerifyStatus::HashMismatch`] state
/// against the on-disk package. A variant with no files (nothing to
/// verify) is treated as a match.
///
/// `variants` maps a variant key (typically a qualified PURL) to that
/// variant's patched files. Returns the indices of **every** variant
/// whose representative patched file is in a [`VerifyStatus::Ready`] or
/// [`VerifyStatus::AlreadyPatched`] state — i.e. its `beforeHash` (or
/// `afterHash`, if already applied) matches the installed bytes. The
/// representative is the lexicographically smallest file with a
/// non-empty `beforeHash`: only a file that modifies existing content
/// can discriminate between distributions (a new file verifies Ready
/// everywhere), and the deterministic pick keeps selection stable
/// across runs (`HashMap` iteration order is randomized).
///
/// A [`VerifyStatus::NotFound`] (a missing pre-existing file) or
/// [`VerifyStatus::HashMismatch`] does **not** count as a match: those
/// signal the variant describes a distribution that is *not* present on
/// disk. A variant with no discriminating file (no files at all, or
/// only new files — nothing to verify) is treated as a match.
///
/// Returning all matches (not just the first) is what lets ecosystems
/// whose variants *coexist* on disk work — e.g. Maven, where several
/// classifier jars (`foo-1.0.jar`, `foo-1.0-linux-x86_64.jar`) live in
/// one version directory and each maps to its own file. For PyPI and
/// RubyGems exactly one distribution is installed per environment, so
/// this usually yields ≤1 index (records of one release that say the
/// same of the copy all match it). The
/// narrow download filter (scan/get) and the rollback dedupe share this
/// helper so release selection stays consistent with apply.
///
/// One more rule for gems, which every reader shares through this
/// function: a copy takes the record written for its own build alone,
/// when that record matches it: its platform's record for a platform
/// gem's copy, the ruby-platform record for a `ruby`-platform copy
/// ([`own_platform_alone`]).
///
/// And one for PyPI: a record made from another artifact of the release
/// than the one the copy was installed from is matched by every file it
/// lists, not one
/// ([`anothers_record`](crate::patch::pypi_wheel::anothers_record)). For
/// such a record a file it adds does count: one the copy already holds
/// with other content says the record is not the copy's, so a record of
/// new files alone is not always a match.
///
/// And a gem record that names another platform than the copy's gemspec
/// does is not the copy's when it lists a file only the other build
/// holds as recorded
/// ([`another_builds_record`](crate::patch::gem_ext::another_builds_record)):
/// the builds of a version share their sources, and a record written for
/// one of them lists its binaries too.
pub async fn select_installed_variants(
    pkg_path: &Path,
    variants: &[(&str, &HashMap<String, PatchFileInfo>)],
) -> Vec<usize> {
    VariantSelector::default().select(pkg_path, variants).await
}

/// Select records for several releases in one read-only pass. This can
/// reuse complete site-packages listings, so start a new pass after any
/// change to the installed tree.
#[derive(Default)]
pub struct VariantSelector {
    listings: crate::patch::conda_copy::MetadataListings,
}

impl VariantSelector {
    /// [`select_installed_variants`] within this pass.
    pub async fn select(
        &mut self,
        pkg_path: &Path,
        variants: &[(&str, &HashMap<String, PatchFileInfo>)],
    ) -> Vec<usize> {
        let matched = matching_variants(&mut self.listings, pkg_path, variants).await;
        own_platform_alone(pkg_path, variants, matched).await
    }
}

/// Match the files in one copy before choosing its preferred platform.
async fn matching_variants(
    listings: &mut crate::patch::conda_copy::MetadataListings,
    pkg_path: &Path,
    variants: &[(&str, &HashMap<String, PatchFileInfo>)],
) -> Vec<usize> {
    let mut matched = Vec::new();
    for (idx, (key, files)) in variants.iter().enumerate() {
        let release = variants.iter().map(|(key, _)| *key);
        if crate::patch::pypi_wheel::anothers_record_in(
            Some(listings),
            pkg_path,
            key,
            release,
            files,
        )
        .await
        .is_some()
        {
            continue;
        }
        if crate::patch::gem_ext::another_builds_record(pkg_path, key, files)
            .await
            .is_some()
        {
            continue;
        }
        if variant_installed_at(pkg_path, key, files, variants).await {
            matched.push(idx);
        }
    }
    matched
}

/// Of the variants `matched` to the gem copy at `pkg_path`, the ones
/// written for the copy's own build alone, when there is one
/// ([`own_platform_records`](crate::patch::gem_ext::own_platform_records)).
/// The builds of a version pack the same sources, so a record of another
/// build can match a copy by its files and is still not that copy's:
///
/// * the ruby-platform record matches a platform gem's copy (its sources
///   are what the copy's binary was built from; on a JRuby copy it may
///   take no file at all);
/// * every platform record that changes a Ruby file matches a
///   `ruby`-platform copy, though none of those builds is installed
///   (#2545).
///
/// `apply` does not apply such a record there, so `apply --check`, `vex`
/// and `rollback` do not judge it there either. Any other selection is
/// returned as it is: a copy whose gemspec does not say which build it
/// is, or one with no record for its build among the matches.
async fn own_platform_alone(
    pkg_path: &Path,
    variants: &[(&str, &HashMap<String, PatchFileInfo>)],
    matched: Vec<usize>,
) -> Vec<usize> {
    use crate::crawlers::types::Ecosystem;
    let gems = matched.len() > 1
        && matched
            .iter()
            .all(|&idx| Ecosystem::from_purl(variants[idx].0) == Some(Ecosystem::Gem));
    if !gems {
        return matched;
    }
    let keys = matched.iter().map(|&idx| variants[idx].0);
    let own = crate::patch::gem_ext::own_platform_records(pkg_path, keys).await;
    if own.is_empty() {
        return matched;
    }
    matched
        .into_iter()
        .filter(|&idx| own.contains(&variants[idx].0))
        .collect()
}

/// [`select_installed_variants`] over every copy in `pkg_paths`: a variant
/// matches when ANY copy holds its distribution (`~/.m2` and the Gradle
/// cache can hold different classifiers of one version). Indices ascend.
pub async fn select_installed_variants_any(
    pkg_paths: &[std::path::PathBuf],
    variants: &[(&str, &HashMap<String, PatchFileInfo>)],
) -> Vec<usize> {
    VariantSelector::default()
        .select_any(pkg_paths, variants)
        .await
}

impl VariantSelector {
    /// [`select_installed_variants_any`] within this pass.
    pub async fn select_any(
        &mut self,
        pkg_paths: &[PathBuf],
        variants: &[(&str, &HashMap<String, PatchFileInfo>)],
    ) -> Vec<usize> {
        use crate::crawlers::types::Ecosystem;
        // Gem and PyPI copies are selected one by one: a gem's takes its own
        // build's record alone, and a PyPI copy is asked which artifact of
        // the release it came from.
        if variants.iter().any(|(key, _)| {
            matches!(
                Ecosystem::from_purl(key),
                Some(Ecosystem::Gem | Ecosystem::Pypi)
            )
        }) {
            if let [path] = pkg_paths {
                return self.select(path, variants).await;
            }
            let mut matched = std::collections::BTreeSet::new();
            for pkg_path in pkg_paths {
                matched.extend(self.select(pkg_path, variants).await);
            }
            return matched.into_iter().collect();
        }
        matching_variants_any_copy(pkg_paths, variants).await
    }
}

/// For variants without per-copy selection rules, the first matching copy is enough.
async fn matching_variants_any_copy(
    pkg_paths: &[PathBuf],
    variants: &[(&str, &HashMap<String, PatchFileInfo>)],
) -> Vec<usize> {
    let mut matched = Vec::new();
    for (idx, (key, files)) in variants.iter().enumerate() {
        for pkg_path in pkg_paths {
            if variant_installed_at(pkg_path, key, files, variants).await {
                matched.push(idx);
                break;
            }
        }
    }
    matched
}

/// Whether the variant `key` (its qualified purl) with `files` describes a
/// distribution installed at `pkg_path` (see [`select_installed_variants`]).
///
/// The representative file is joined through
/// [`installed_copies`](crate::crawlers::gradle_cache::installed_copies),
/// so a Gradle `files-2.1` version dir is checked in every hash directory
/// holding it (the identity for any other layout). A member-keyed Maven
/// record ([`jvm_jar::classify`](crate::patch::jvm_jar::classify)) is checked
/// against the members of its jar instead.
async fn variant_installed_at(
    pkg_path: &Path,
    key: &str,
    files: &HashMap<String, PatchFileInfo>,
    variants: &[(&str, &HashMap<String, PatchFileInfo>)],
) -> bool {
    use crate::crawlers::types::Ecosystem;
    use crate::patch::jvm_jar::{self, RecordShape};
    if let RecordShape::Members { jar_leaf } = jvm_jar::classify(key, files) {
        for dir in jvm_jar::jar_copies(pkg_path, &jar_leaf) {
            if matches!(
                jvm_jar::verify_members(&dir, &jar_leaf, files).await,
                VerifyStatus::Ready | VerifyStatus::AlreadyPatched
            ) {
                return true;
            }
        }
        return false;
    }
    // A native gem's copy does not hold every build input of its source
    // gem; those cannot tell distributions apart (see `gem_ext`).
    let files = &*crate::patch::gem_ext::discriminating_files(pkg_path, key, files).await;
    // Representative file: only a file that modifies existing content
    // (non-empty `beforeHash`) can discriminate between distributions —
    // a NEW file (empty `beforeHash`) verifies Ready against any
    // environment, so it can neither identify nor disqualify a variant.
    // Take the lexicographically smallest such key so the choice is
    // deterministic (`HashMap` iteration order is randomized per
    // instance). No discriminating file (no files at all, or only new
    // files) — nothing to disqualify the variant.
    let representative = files
        .iter()
        .filter(|(_, info)| !info.before_hash.is_empty())
        .min_by(|(a, _), (b, _)| a.cmp(b));
    let Some((file_name, file_info)) = representative else {
        return true;
    };
    let single = HashMap::from([(file_name.clone(), file_info.clone())]);
    for (dir, copy_files) in crate::crawlers::gradle_cache::installed_copies(pkg_path, &single) {
        for (name, info) in &copy_files {
            let verify = verify_file_patch(&dir, name, info).await;
            if verify.status == VerifyStatus::HashMismatch
                && variants.len() > 1
                && Ecosystem::from_purl(key) == Some(Ecosystem::Gem)
            {
                if let Some(ruby) = crate::patch::gem_ext::RubyRecord::for_graft(
                    pkg_path,
                    key,
                    variants.iter().copied(),
                )
                .await
                {
                    if ruby.matches_graft(pkg_path, key, files, &verify).await {
                        return true;
                    }
                }
            }
            // `UnreadableMode` is a file whose content matches: the
            // variant is the installed one, and applying it reports the
            // mode.
            if matches!(
                verify.status,
                VerifyStatus::Ready | VerifyStatus::AlreadyPatched | VerifyStatus::UnreadableMode
            ) {
                return true;
            }
        }
    }
    false
}

/// The message for a cached blob whose bytes hash to `actual`, not to the
/// hash it is named by (a line-ending-converting checkout, a truncated
/// file). The cache entry is what is wrong and re-running the command
/// cannot help, so it names the file and the command that replaces it.
pub(crate) fn corrupt_blob_error(blob: &Path, actual: &str) -> String {
    format!(
        "Hash verification failed before patch: blob {} is corrupt (its content hashes to \
         {actual}). Run `socket-patch repair` to download it again.",
        blob.display()
    )
}

/// Apply a patch to a single file: a [`PackageWrite`] of one file, staged,
/// committed and finished. See there for the permission policy and for
/// what the stage + rename guarantees.
///
/// This variant writes to exactly the one package root it is given; the
/// pnpm peer-variant store copies are handled at package level by
/// `apply_package_patch` / `rollback_package_patch`, with a full verify per
/// copy.
///
/// Returns `Ok(Some(warning))` when the bytes are committed but a
/// best-effort step failed: the file's owner could not be kept (an
/// unprivileged caller cannot give the fresh inode to another uid/gid) or
/// stale Python bytecode could not be removed. The file IS patched; the
/// caller reports the warning.
pub(crate) async fn apply_file_patch_at(
    pkg_path: &Path,
    file_name: &str,
    patched_content: &[u8],
    expected_hash: &str,
) -> Result<Option<String>, std::io::Error> {
    let change = FileChange::Write {
        content: patched_content.to_vec(),
        hash: expected_hash.to_string(),
        mode: None,
    };
    let (write, warning) = stage_change(PackageWrite::new(), pkg_path, file_name, change)
        .await
        .map_err(|e| e.source)?;
    let write = commit_package(write).await.map_err(|e| e.source)?;

    // A rewritten `.py` file can't be trusted to invalidate its bytecode
    // (#819): drop it so the next import compiles the new source.
    let filepath = pkg_path.join(normalize_file_path(file_name));
    let mut warnings: Vec<String> = warning.into_iter().collect();
    warnings.extend(remove_stale_bytecode(&filepath, StaleBytecode::All).await);
    warnings.extend(finish_package(write).await);
    Ok((!warnings.is_empty()).then(|| warnings.join("; ")))
}

/// One file's change in a [`PackageWrite`].
pub(crate) enum FileChange {
    /// Replace (or create) the file with `content`, which must hash to
    /// `hash`. With `mode` (a patch entry's, see [`FileMode`]) the file
    /// replaced loses the write bits that mode does not grant.
    Write {
        content: Vec<u8>,
        hash: String,
        mode: Option<FileMode>,
    },
    /// Remove the file (rollback of a file the patch added).
    Delete,
}

/// Why a [`PackageWrite`] could not be staged or committed. Every file is
/// as it was before the write, except those `not_restored` names.
#[derive(Debug)]
pub(crate) struct PackageWriteError {
    /// The manifest key of the file the failure is about; `None` for a
    /// failure of the whole batch (the durability barrier).
    pub file: Option<String>,
    /// Whether the failed change was a [`FileChange::Delete`].
    pub delete: bool,
    pub source: std::io::Error,
    /// Files that were already committed and could not be put back, each
    /// as `<file>: <why>`.
    pub not_restored: Vec<String>,
}

/// The end of a failure message when the unwind of a [`PackageWrite`] was
/// incomplete (`not_restored` as [`PackageWrite::undo`] returns it); empty
/// when every file was put back.
pub(crate) fn not_restored_note(not_restored: &[String]) -> String {
    if not_restored.is_empty() {
        String::new()
    } else {
        format!(
            "; these files could not be put back and are left changed: {}",
            not_restored.join(", ")
        )
    }
}

/// The file changes of one package copy, made together: every change is
/// staged in full before the first is committed, and a commit that fails
/// part-way puts the files it already replaced back, so a failure leaves
/// the package as it was.
///
/// **Staging** ([`PackageWrite::stage_write`]) hash-checks the bytes
/// against the hash the caller expects BEFORE anything touches disk, then
/// writes them to a sibling stage file that already carries the mode and
/// owner the file will have:
///
/// 1. **Existing file**: its exact mode (setuid/setgid included) and its
///    uid/gid. The bytes land on a fresh inode, so a read-only target needs
///    no write grant; only a read-only parent directory is relaxed, until
///    the write is closed.
/// 2. **New file** (created by the patch): the parent directory's owner
///    and mode `0o444`, as an unpacked tarball leaves package files.
///
/// On Windows there is no `uid`/`gid`; the read-only attribute is kept on
/// existing files and set on new ones.
///
/// **Committing** ([`PackageWrite::commit`]) flushes the staged bytes to
/// the device once, then renames each stage over its file. `rename(2)` is
/// atomic: a reader, a crash or an interruption finds the old file or the
/// new one, complete and with its final permissions, never a mix. It
/// replaces only the directory entry, which is also the copy-on-write
/// isolation for shared inodes: a hardlinked sibling (pnpm's
/// content-addressable store, the bun / uv caches, Go's module cache)
/// keeps the old inode, and a symlink into a store is replaced by a
/// private regular file instead of being written through. Before the first
/// rename every entry about to be replaced is given a second, sibling name
/// ([`save_original`]); [`PackageWrite::undo`] renames those back, and
/// closing the write removes them.
///
/// What an interruption can still leave is a package with some files
/// renamed and the rest not (the renames run back to back, so the window
/// is as short as it can be without a journal): the next `apply` (or
/// `rollback`) finishes it, and sweeps the stages and second names the
/// interrupted run left behind ([`sweep_stale_stages`]).
///
/// **Durability**: each stage's bytes are `fsync`ed when it is written and
/// the device cache is flushed once before the first rename, so a file a
/// crash finds renamed is never torn; the directories are synced, and the
/// device flushed again, once when the write is closed (see
/// `utils::durability`).
///
/// Blocking: run it on the blocking pool ([`stage_change`],
/// [`commit_package`], [`finish_package`], [`abort_package`]).
pub(crate) struct PackageWrite {
    ops: Vec<FileOp>,
    /// `ops[..committed]` are in place.
    committed: usize,
    /// Whether a directory entry changed since the directories were last
    /// synced.
    unsynced: bool,
    /// Every directory holding a changed file: flushed before the commit
    /// and synced when the write is closed.
    dirs: std::collections::BTreeSet<PathBuf>,
    /// Read-only directories relaxed for the stages and renames.
    relaxed: Vec<DirWriteGuard>,
    /// Directories created for patch-added files, parents first: removed
    /// again, while empty, when the write is closed without its files.
    created_dirs: Vec<PathBuf>,
}

struct FileOp {
    /// The manifest key, for reports.
    file: String,
    dest: PathBuf,
    /// The package directory's real path, which `dest`'s directory is
    /// checked against again right before the rename or unlink.
    root: PathBuf,
    /// The staged content to rename over `dest`; `None` removes `dest`.
    staged: Option<crate::utils::fs::Staged>,
    /// Whether `dest` held an entry when the change was staged.
    existed: bool,
    /// Where the entry `dest` held before the commit is kept until the
    /// write is closed.
    saved: Option<PathBuf>,
    /// A change the package is whole without (the `RECORD` rows of a PyPI
    /// patch, see [`PackageWrite::stage_optional_write`]): when it cannot
    /// be made it is skipped, with the reason kept in `skipped`, instead
    /// of unwinding the write.
    optional: bool,
    /// Why an optional change was not made.
    skipped: Option<String>,
}

/// Box the future `make` returns, built in this (non-async) frame so that
/// the caller's poll frame holds only the pointer.
///
/// A debug build keeps room in an `async fn`'s poll frame for every future
/// it awaits inline, in every branch, and `Box::pin(big(..))` written there
/// builds the future in that frame first. The patch engines sit deep in the
/// call chain of `apply`, `rollback` and `remove`, and the whole chain has
/// to fit the stack of the thread it runs on (2 MiB for a test's). Here the
/// temporary is in a frame that is gone before anything is polled: never
/// inlined, or it would be the caller's again.
///
/// The CLI has the same helper for its command frames
/// (`ecosystem_dispatch::boxed`), without the `Send` bound: this one keeps
/// the engines' futures `Send`, as they were before they were boxed. Keep
/// the two in step.
#[inline(never)]
pub(crate) fn boxed<'a, T, F, Fut>(
    make: F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T> + Send + 'a,
{
    Box::pin(make())
}

/// The sibling name an original is kept under during a [`PackageWrite`].
const SAVED_PREFIX: &str = ".socket-orig-";

/// The sibling names an optional change is staged under, and its original
/// kept under, during a [`PackageWrite`] (see
/// [`PackageWrite::stage_optional_write`]). They are not the names of a
/// package file's stage and original, so [`sweep_optional_leftovers`] can
/// remove them at any age without ever taking one of those.
const OPTIONAL_STAGE_PREFIX: &str = ".socket-optional-stage-";
const OPTIONAL_SAVED_PREFIX: &str = ".socket-optional-orig-";

/// The prefixes of the sibling names a change of a [`PackageWrite`] goes
/// by, `(stage, set-aside original)`: every file the write puts beside an
/// optional change carries a name of the optional pair.
fn side_prefixes(optional: bool) -> (&'static str, &'static str) {
    if optional {
        (OPTIONAL_STAGE_PREFIX, OPTIONAL_SAVED_PREFIX)
    } else {
        (".socket-stage-", SAVED_PREFIX)
    }
}

/// The sibling name an original is left under when [`PackageWrite::undo`]
/// could not put it back. [`sweep_stale_stages`] never removes it: it is
/// the only copy of what the file held.
const KEPT_PREFIX: &str = ".socket-kept-";

/// How old a leftover of an interrupted [`PackageWrite`] must be before
/// [`sweep_stale_stages`] removes it: far longer than any write holds one,
/// so a write another project's run is making in a shared cache is never
/// swept from under it.
pub(crate) const STALE_STAGE_AGE: std::time::Duration = std::time::Duration::from_secs(600);

/// Remove what an interrupted [`PackageWrite`] left beside the patch files
/// `files` of the package at `pkg_path`, once older than `older_than`:
/// stages that were never renamed (`.socket-stage-<name>-<uuid>`) and
/// originals that were never dropped (`.socket-orig-<name>-<uuid>`).
/// Neither is the package's content: a stage holds bytes that were never
/// committed, and a set-aside original is what a file held before a rename
/// that already happened, or a second name of the file itself.
/// Best-effort; directories and any other name are left alone, an original
/// a failed undo kept (`.socket-kept-…`) among them.
pub(crate) async fn sweep_stale_stages(
    pkg_path: &Path,
    files: &HashMap<String, PatchFileInfo>,
    older_than: std::time::Duration,
) {
    let dirs: std::collections::BTreeSet<PathBuf> = files
        .keys()
        .map(|key| normalize_file_path(key))
        .filter(|rel| is_safe_relative_subpath(rel))
        .filter_map(|rel| pkg_path.join(rel).parent().map(Path::to_path_buf))
        .collect();
    crate::utils::fs::run_blocking(move || {
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let stale: Vec<PathBuf> = entries
                .flatten()
                .filter(|entry| is_stale_stage(entry, older_than))
                .map(|entry| entry.path())
                .collect();
            if stale.is_empty() {
                continue;
            }
            // Unlinking needs write permission on the directory.
            let guard = std::fs::metadata(&dir)
                .ok()
                .map(|meta| DirWriteGuard::relax_blocking(&dir, &meta));
            for path in stale {
                let _ = std::fs::remove_file(path);
            }
            if let Some(guard) = guard {
                guard.restore_blocking();
            }
        }
    })
    .await
}

/// Remove what an interrupted [`PackageWrite`] left of the optional change
/// `file` in `dir` (see [`PackageWrite::stage_optional_write`]): its stage
/// and its set-aside original, whatever their age. Best-effort.
///
/// A stage of a package file is left alone for [`STALE_STAGE_AGE`], in
/// case a write in another project's run is about to rename it: taking it
/// would fail that package. An optional change is staged under names of
/// its own, which are the only ones removed here, and it fails nothing
/// when its stage is gone (the write that owns it goes on, and says the
/// change was not made). So its leftovers need not wait, and must not: the
/// run that finishes an interrupted one comes seconds after it and may be
/// the last to look at the package (a rollback drops the patch's record).
pub(crate) async fn sweep_optional_leftovers(dir: &Path, file: &str) {
    let (dir, file) = (dir.to_path_buf(), file.to_string());
    crate::utils::fs::run_blocking(move || {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        // `<prefix><file>-<uuid>`, and not a directory (`DirEntry::metadata`
        // does not follow a symlink).
        let is_leftover = |entry: &std::fs::DirEntry| {
            let name = entry.file_name();
            let named = name.to_str().is_some_and(|name| {
                [OPTIONAL_STAGE_PREFIX, OPTIONAL_SAVED_PREFIX]
                    .iter()
                    .any(|prefix| {
                        name.strip_prefix(prefix)
                            .and_then(|rest| rest.strip_prefix(file.as_str()))
                            .and_then(|rest| rest.strip_prefix('-'))
                            .is_some_and(|uuid| uuid::Uuid::try_parse(uuid).is_ok())
                    })
            });
            named && entry.metadata().is_ok_and(|meta| !meta.is_dir())
        };
        let leftovers: Vec<PathBuf> = entries
            .flatten()
            .filter(is_leftover)
            .map(|entry| entry.path())
            .collect();
        if leftovers.is_empty() {
            return;
        }
        // Unlinking needs write permission on the directory.
        let guard = std::fs::metadata(&dir)
            .ok()
            .map(|meta| DirWriteGuard::relax_blocking(&dir, &meta));
        for path in leftovers {
            let _ = std::fs::remove_file(path);
        }
        if let Some(guard) = guard {
            guard.restore_blocking();
        }
    })
    .await
}

/// Whether `entry` is a stage or set-aside original this engine names
/// (`<prefix><file name>-<uuid>`), not a directory, and at least
/// `older_than` old. The age is the entry's inode-change time on Unix (a
/// set-aside original is a hard link, whose modification time is the
/// file's own), its modification time elsewhere.
fn is_stale_stage(entry: &std::fs::DirEntry, older_than: std::time::Duration) -> bool {
    let name = entry.file_name();
    let Some(name) = name.to_str() else {
        return false;
    };
    let named = [".socket-stage-", SAVED_PREFIX].iter().any(|prefix| {
        name.strip_prefix(prefix)
            // `-` and the 36 characters of a hyphenated uuid.
            .and_then(|rest| rest.get(rest.len().checked_sub(37).filter(|at| *at > 0)?..))
            .and_then(|suffix| suffix.strip_prefix('-'))
            .is_some_and(|uuid| uuid::Uuid::try_parse(uuid).is_ok())
    });
    // `DirEntry::metadata` does not follow a symlink.
    let Some(meta) = entry.metadata().ok().filter(|m| named && !m.is_dir()) else {
        return false;
    };
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(meta.ctime().max(0) as u64)
    };
    #[cfg(not(unix))]
    let changed = match meta.modified() {
        Ok(time) => time,
        Err(_) => return false,
    };
    // An entry stamped in the future (clock skew) is not stale.
    changed.elapsed().is_ok_and(|age| age >= older_than)
}

/// Keep the entry at `dest` reachable as `saved` while a stage is renamed
/// over it: a hard link, so [`PackageWrite::undo`] renames the very same
/// inode back (bytes, mode, owner, times and its other links). Where the
/// filesystem has no hard links, or refuses this one (Linux's
/// `protected_hardlinks` for another user's file), a private copy with the
/// same mode and owner stands in ([`copy_original`]), staged under
/// `stage_prefix` until it is renamed to `saved`.
fn save_original(dest: &Path, saved: &Path, stage_prefix: &str) -> std::io::Result<()> {
    if std::fs::hard_link(dest, saved).is_ok() {
        return Ok(());
    }
    let copy = copy_original(dest, stage_prefix)?;
    std::fs::rename(copy.stage(), saved).inspect_err(|_| copy.discard())
}

/// A private copy of the entry at `dest`, with its mode and owner, staged
/// beside it as `<stage_prefix><file name>-<uuid>`. A run killed before
/// the copy gets its final name leaves it under that one, so the prefix is
/// that of the change's own stage: whatever removes the leftover stages of
/// the change removes this one with them.
fn copy_original(dest: &Path, stage_prefix: &str) -> std::io::Result<crate::utils::fs::Staged> {
    use crate::utils::fs::{stage_blocking_as, StageAttrs, StageSync};
    let meta = std::fs::metadata(dest)?;
    let bytes = crate::utils::fs::read_regular_to_bytes_sync(dest)?;
    // Synced like any stage: after an undo this copy IS the file.
    stage_blocking_as(
        dest,
        stage_prefix,
        &bytes,
        &StageAttrs::of(&meta),
        StageSync::Batched,
    )
}

impl PackageWrite {
    pub(crate) fn new() -> Self {
        Self {
            ops: Vec::new(),
            committed: 0,
            unsynced: false,
            dirs: std::collections::BTreeSet::new(),
            relaxed: Vec::new(),
            created_dirs: Vec::new(),
        }
    }

    /// Make `dir` ready to hold a stage: an existing directory is relaxed
    /// when read-only (Go's module cache and some Nix/Bazel layouts mark
    /// directories `0o555`, and creating a stage or renaming over an entry
    /// needs write permission on the directory, not on the file); a missing
    /// one (a patch adding a file under a new subdirectory) is created,
    /// relaxing its nearest existing ancestor instead. A non-directory
    /// sitting where `dir` should be fails inside `create_dir_all`.
    fn open_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        if !self.dirs.insert(dir.to_path_buf()) {
            return Ok(());
        }
        match std::fs::metadata(dir) {
            Ok(meta) if meta.is_dir() => {
                self.relaxed.push(DirWriteGuard::relax_blocking(dir, &meta));
                Ok(())
            }
            _ => {
                let mut missing = Vec::new();
                let mut cur = Some(dir);
                while let Some(p) = cur {
                    if let Ok(meta) = std::fs::metadata(p) {
                        if self.dirs.insert(p.to_path_buf()) {
                            self.relaxed.push(DirWriteGuard::relax_blocking(p, &meta));
                        }
                        break;
                    }
                    missing.push(p.to_path_buf());
                    cur = p.parent();
                }
                // Recorded before the mkdir, so a chain that fails half-way
                // is still removed when the write is closed.
                self.dirs.extend(missing.iter().cloned());
                self.created_dirs.extend(missing.into_iter().rev());
                std::fs::create_dir_all(dir)
            }
        }
    }

    /// Stage `content` for the manifest key `file_name` of the package at
    /// `pkg_path`. `Ok(Some(warning))` when the stage could not be given
    /// the file's owner. Nothing the package holds has changed yet.
    ///
    /// The stage has the mode of the file it replaces, bit for bit, less
    /// the group-write and other-write bits `mode` (the entry's, see
    /// [`FileMode`]) does not grant; without a `mode` nothing is cleared.
    pub(crate) fn stage_write(
        &mut self,
        pkg_path: &Path,
        file_name: &str,
        content: &[u8],
        expected_hash: &str,
        mode: Option<&FileMode>,
    ) -> std::io::Result<Option<String>> {
        self.stage(pkg_path, file_name, content, expected_hash, mode, false)
    }

    /// [`PackageWrite::stage_write`], or
    /// [`PackageWrite::stage_optional_write`] when `optional`.
    fn stage(
        &mut self,
        pkg_path: &Path,
        file_name: &str,
        content: &[u8],
        expected_hash: &str,
        mode: Option<&FileMode>,
        optional: bool,
    ) -> std::io::Result<Option<String>> {
        use crate::utils::fs::{stage_blocking_as, StageAttrs, StageMode, StageSync};
        let (dest, root) = checked_dest(pkg_path, file_name, "write")?;
        // An optional change is renamed last: over a file this write
        // already changes it would replace what the package's own change
        // put there. Compared without regard to case, as most file systems
        // these run on resolve names.
        if optional {
            let same = |a: &Path, b: &Path| {
                a == b || a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
            };
            if self.ops.iter().any(|op| same(&op.dest, &dest)) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("{file_name} is already changed by this write"),
                ));
            }
        }

        // Hash-check the in-memory content BEFORE touching disk: a corrupt
        // blob errors out before any disk write.
        let content_hash = compute_git_sha256_from_bytes(content);
        if content_hash != expected_hash {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "Hash verification failed before patch. Expected: {}, Got: {}",
                    expected_hash, content_hash
                ),
            ));
        }

        // `None`: the file is created by this patch.
        let existing = std::fs::metadata(&dest).ok();
        let parent = dest.parent().map(Path::to_path_buf);
        if let Some(parent) = &parent {
            self.open_dir(parent)?;
        }
        let mut attrs = match &existing {
            Some(meta) => StageAttrs::of(meta),
            None => StageAttrs {
                mode: StageMode::ReadOnly,
                owner: parent
                    .as_deref()
                    .and_then(|parent| std::fs::metadata(parent).ok())
                    .and_then(|meta| StageAttrs::of(&meta).owner),
            },
        };
        // The write bits the entry's mode does not grant are left out of
        // the stage's mode, so the rename is also what clears them.
        let tightened = existing
            .as_ref()
            .zip(mode)
            .and_then(|(meta, mode)| without_excess_write_bits(meta, mode));
        if let Some(perms) = &tightened {
            // A captured write (below) is given the mode its file has when
            // the group commit replaces it, and one that changes no byte is
            // never written, so a group commit cannot clear the bits; and
            // nothing is written for real while one is open. No in-place
            // apply runs inside one: refuse, rather than report bits
            // cleared that were not.
            if crate::utils::group_commit::is_capturing(&dest) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!(
                        "{}: its permission bits cannot be cleared while the run's writes \
                         are grouped",
                        dest.display()
                    ),
                ));
            }
            attrs.mode = StageMode::Of(perms.clone());
        }
        // Inside an open group commit a commit point under its root is
        // captured instead of written (see `utils::group_commit`).
        if crate::utils::group_commit::capture_write(&dest, content, existing.is_some()) {
            return Ok(None);
        }
        let (prefix, _) = side_prefixes(optional);
        let staged = stage_blocking_as(&dest, prefix, content, &attrs, StageSync::Batched)?;
        let warning = staged.owner_error.as_ref().map(|e| {
            let (uid, gid) = attrs.owner.unwrap_or_default();
            format!(
                "{}: patched, but {OWNERSHIP_NOT_RESTORED_MARKER} to uid {uid} gid {gid}: {e}",
                dest.display()
            )
        });
        self.ops.push(FileOp {
            file: file_name.to_string(),
            // The directory ENTRY: a dangling symlink is one to keep too.
            existed: std::fs::symlink_metadata(&dest).is_ok(),
            dest,
            root,
            staged: Some(staged),
            saved: None,
            optional,
            skipped: None,
        });
        Ok(warning)
    }

    /// [`PackageWrite::stage_write`] for a change the package is whole
    /// without: the file is staged with the others, covered by the same
    /// device flush and renamed after them, but a failure to set its
    /// original aside or to rename it is kept for
    /// [`PackageWrite::optional_failure`] instead of failing the write and
    /// putting every other file back. Its stage and its set-aside original
    /// carry names of their own (see [`sweep_optional_leftovers`]). On
    /// `Err` nothing was staged and the write goes on without it: a file
    /// this write already changes is refused.
    pub(crate) fn stage_optional_write(
        &mut self,
        pkg_path: &Path,
        file_name: &str,
        content: &[u8],
        expected_hash: &str,
    ) -> std::io::Result<Option<String>> {
        self.stage(pkg_path, file_name, content, expected_hash, None, true)
    }

    /// Why an optional change of a committed write was not made; `None`
    /// when each was (or none was staged).
    pub(crate) fn optional_failure(&self) -> Option<String> {
        self.ops.iter().find_map(|op| op.skipped.clone())
    }

    /// Plan the removal of the manifest key `file_name` from the package
    /// at `pkg_path`; the file is removed by [`PackageWrite::commit`].
    pub(crate) fn stage_delete(&mut self, pkg_path: &Path, file_name: &str) -> std::io::Result<()> {
        // SECURITY: a poisoned manifest entry (empty beforeHash + a
        // `../../`/absolute key) must not unlink a file outside the
        // package directory.
        let (dest, root) = checked_dest(pkg_path, file_name, "delete")?;
        // Unlinking needs write permission on the parent directory.
        if let Some(parent) = dest.parent() {
            if let Ok(meta) = std::fs::metadata(parent) {
                if self.dirs.insert(parent.to_path_buf()) {
                    self.relaxed
                        .push(DirWriteGuard::relax_blocking(parent, &meta));
                }
            }
        }
        self.ops.push(FileOp {
            file: file_name.to_string(),
            dest,
            root,
            staged: None,
            existed: true,
            saved: None,
            optional: false,
            skipped: None,
        });
        Ok(())
    }

    /// Make every staged change. On `Err` the changes already made were
    /// put back (see [`PackageWriteError::not_restored`]).
    pub(crate) fn commit(&mut self) -> Result<(), PackageWriteError> {
        // Each stage's data was fsynced when it was written; one flush per
        // device makes the whole batch durable before a rename names it.
        if let Err(source) = crate::utils::durability::flush_devices_blocking(&self.dirs) {
            return Err(PackageWriteError {
                file: None,
                delete: false,
                source,
                not_restored: Vec::new(),
            });
        }
        self.unsynced = !self.ops.is_empty();
        // Every original gets its second name before the first file
        // changes, so the renames, the only steps between which the package
        // is neither all old nor all new, run back to back.
        for index in 0..self.ops.len() {
            let op = &mut self.ops[index];
            if op.staged.is_some() && op.existed {
                let (stage_prefix, saved_prefix) = side_prefixes(op.optional);
                let saved = crate::utils::fs::stage_path(&op.dest, saved_prefix);
                if let Err(source) = save_original(&op.dest, &saved, stage_prefix) {
                    if op.optional {
                        op.skipped = Some(source.to_string());
                        continue;
                    }
                    return Err(PackageWriteError {
                        file: Some(op.file.clone()),
                        delete: false,
                        source,
                        not_restored: Vec::new(),
                    });
                }
                op.saved = Some(saved);
            }
        }
        for index in 0..self.ops.len() {
            if self.ops[index].skipped.is_none() {
                if let Err(source) = self.commit_op(index) {
                    if !self.ops[index].optional {
                        return Err(PackageWriteError {
                            file: Some(self.ops[index].file.clone()),
                            delete: self.ops[index].staged.is_none(),
                            source,
                            not_restored: self.undo(),
                        });
                    }
                    // The package is whole without it: its stage is
                    // dropped when the write is closed.
                    self.ops[index].skipped = Some(source.to_string());
                }
            }
            self.committed = index + 1;
        }
        Ok(())
    }

    fn commit_op(&mut self, index: usize) -> std::io::Result<()> {
        let op = &mut self.ops[index];
        crate::utils::failpoint::hit_or_error("patch_file_commit")?;
        let action = if op.staged.is_some() {
            "write"
        } else {
            "delete"
        };
        crate::utils::containment::ensure_entry_within(&op.root, &op.dest, action)?;
        match &op.staged {
            Some(staged) => staged.commit()?,
            None => {
                // Set aside, not unlinked: `undo` can still put it back.
                let saved = crate::utils::fs::stage_path(&op.dest, SAVED_PREFIX);
                std::fs::rename(&op.dest, &saved)?;
                op.saved = Some(saved);
            }
        }
        crate::utils::failpoint::hit("patch_file_committed");
        Ok(())
    }

    /// Put back every change [`PackageWrite::commit`] made, newest first.
    /// Returns the files that could not be put back, each as
    /// `<file>: <why>`; an original that could not be renamed back stays
    /// under the name the message gives.
    pub(crate) fn undo(&mut self) -> Vec<String> {
        let mut not_restored = Vec::new();
        for op in self.ops[..self.committed].iter_mut().rev() {
            // An optional change that was not made left its file alone.
            if op.skipped.is_some() {
                continue;
            }
            match op.saved.take() {
                Some(saved) => {
                    if let Err(e) = std::fs::rename(&saved, &op.dest) {
                        // Under a name no later run sweeps as a leftover.
                        let kept = crate::utils::fs::stage_path(&op.dest, KEPT_PREFIX);
                        let at = match std::fs::rename(&saved, &kept) {
                            Ok(()) => kept,
                            Err(_) => saved,
                        };
                        not_restored.push(format!(
                            "{}: {e} (its original is kept at {})",
                            op.file,
                            at.display()
                        ));
                    }
                }
                // A file the write created.
                None => {
                    if let Err(e) = std::fs::remove_file(&op.dest) {
                        if !is_missing_path(&e) {
                            not_restored.push(format!("{}: {e}", op.file));
                        }
                    }
                }
            }
        }
        self.committed = 0;
        not_restored
    }

    /// Close the write as it stands: the stages not renamed and the
    /// originals still set aside are removed (which makes a commit final),
    /// directories created for files that are not there are removed, the
    /// directories are synced, and the relaxed ones get their modes back.
    /// Returns a warning per set-aside original that could not be removed.
    fn close(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        for op in self.ops.drain(..) {
            if let Some(staged) = &op.staged {
                staged.discard();
            }
            if let Some(saved) = op.saved {
                if let Err(e) = std::fs::remove_file(&saved) {
                    if !is_missing_path(&e) {
                        warnings.push(format!(
                            "could not remove {}, the pre-change copy of {}: {e}",
                            saved.display(),
                            op.file
                        ));
                    }
                }
            }
        }
        self.committed = 0;
        // `remove_dir` refuses a directory that holds anything, so one a
        // committed file now lives in stays.
        for dir in self.created_dirs.drain(..).rev() {
            let _ = std::fs::remove_dir(dir);
        }
        // The renames and unlinks only changed directory entries; sync the
        // directories, once, so they survive a crash. Best-effort.
        if std::mem::take(&mut self.unsynced) {
            let _ = crate::utils::durability::sync_dirs_blocking(&self.dirs);
        }
        for guard in self.relaxed.drain(..).rev() {
            guard.restore_blocking();
        }
        warnings
    }
}

impl Drop for PackageWrite {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Stage one more change, for the manifest key `file` of the package at
/// `pkg_path`. Returns the write and the stage's ownership warning. On
/// `Err` the write is closed: the package is untouched.
pub(crate) async fn stage_change(
    mut write: PackageWrite,
    pkg_path: &Path,
    file: &str,
    change: FileChange,
) -> Result<(PackageWrite, Option<String>), PackageWriteError> {
    let (pkg_path, file) = (pkg_path.to_path_buf(), file.to_string());
    crate::utils::fs::run_blocking(move || {
        let staged = match &change {
            FileChange::Write {
                content,
                hash,
                mode,
            } => write.stage_write(&pkg_path, &file, content, hash, mode.as_ref()),
            FileChange::Delete => write.stage_delete(&pkg_path, &file).map(|()| None),
        };
        match staged {
            Ok(warning) => Ok((write, warning)),
            Err(source) => Err(PackageWriteError {
                file: Some(file),
                delete: matches!(change, FileChange::Delete),
                source,
                not_restored: Vec::new(),
            }),
        }
    })
    .await
}

/// [`PackageWrite::stage_optional_write`] of `content` as `file` in `dir`.
/// The write comes back either way: on `Err` it holds what it held.
pub(crate) async fn stage_optional_change(
    mut write: PackageWrite,
    dir: &Path,
    file: &str,
    content: Vec<u8>,
) -> (PackageWrite, std::io::Result<Option<String>>) {
    let (dir, file) = (dir.to_path_buf(), file.to_string());
    crate::utils::fs::run_blocking(move || {
        let hash = compute_git_sha256_from_bytes(&content);
        let staged = write.stage_optional_write(&dir, &file, &content, &hash);
        (write, staged)
    })
    .await
}

/// Make the optional change `content` of `file` in `dir` on its own, for a
/// run that writes no file of a package: staged, flushed, renamed and
/// closed like one that rides a package's write, under the same names.
/// `Ok` with the warnings of a change that was made (an owner that could
/// not be kept, a set-aside copy that could not be removed); `Err` with
/// why it was not.
pub(crate) async fn write_optional_change(
    dir: &Path,
    file: &str,
    content: Vec<u8>,
) -> Result<Vec<String>, String> {
    let (write, staged) = stage_optional_change(PackageWrite::new(), dir, file, content).await;
    let mut warnings: Vec<String> = match staged {
        Ok(warning) => warning.into_iter().collect(),
        Err(e) => {
            abort_package(write).await;
            return Err(e.to_string());
        }
    };
    let write = commit_package(write)
        .await
        .map_err(|e| e.source.to_string())?;
    let failure = write.optional_failure();
    warnings.extend(finish_package(write).await);
    match failure {
        Some(why) => Err(why),
        None => Ok(warnings),
    }
}

/// [`PackageWrite::commit`]. On `Err` the write is closed and the package
/// is as it was (see [`PackageWriteError::not_restored`]).
pub(crate) async fn commit_package(
    mut write: PackageWrite,
) -> Result<PackageWrite, PackageWriteError> {
    // A durable commit point: every artifact written without an fsync so
    // far is made durable first (see `utils::durability`).
    let barrier = crate::utils::durability::barrier().await;
    crate::utils::fs::run_blocking(move || {
        if let Err(source) = barrier {
            return Err(PackageWriteError {
                file: None,
                delete: false,
                source,
                not_restored: Vec::new(),
            });
        }
        write.commit()?;
        Ok(write)
    })
    .await
}

/// Close a write that was not committed: its stages are removed and the
/// package is untouched.
pub(crate) async fn abort_package(write: PackageWrite) {
    crate::utils::fs::run_blocking(move || drop(write)).await
}

/// [`PackageWrite::undo`], then close the write: the package is back as it
/// was, except for the files returned (`<file>: <why>`).
pub(crate) async fn undo_package(mut write: PackageWrite) -> Vec<String> {
    crate::utils::fs::run_blocking(move || write.undo()).await
}

/// Close a committed write, making it final. Returns warnings (see
/// [`PackageWrite::close`]).
pub(crate) async fn finish_package(mut write: PackageWrite) -> Vec<String> {
    crate::utils::fs::run_blocking(move || write.close()).await
}

/// Which `__pycache__` entries of a module [`remove_stale_bytecode`]
/// deletes.
#[derive(Clone, Copy)]
pub(crate) enum StaleBytecode {
    /// Every `.pyc` of the module: its source was just rewritten (or
    /// deleted), so none of them was compiled from what is on disk now.
    All,
    /// Only `.pyc` files no newer than the source: compiled before the
    /// source was last written, so possibly from older bytes. Bytecode
    /// compiled after it (the first import following an earlier apply)
    /// is kept.
    NotNewerThanSource,
}

/// Delete the `__pycache__/<stem>.<tag>[.opt-N].pyc` bytecode CPython
/// compiled from the `.py` file `source`. A no-op for any other file.
///
/// A timestamp-validated `.pyc` records only the source's mtime in whole
/// seconds and its size, so after a same-size rewrite in the same second
/// it still matches and the old code keeps running (#819); an
/// unchecked-hash `.pyc` is never revalidated at all. Bytecode is a cache:
/// the next import recompiles it from the source on disk. A `<stem>.pyc`
/// beside the source is not touched: under Python 3 that is sourceless
/// bytecode a package may ship, not a cache.
///
/// Only regular files are removed (never through a symlink), and a
/// read-only `__pycache__` is relaxed for the delete and put back. Returns
/// a warning when a stale file could not be removed; the source write has
/// already committed either way.
pub(crate) async fn remove_stale_bytecode(source: &Path, which: StaleBytecode) -> Option<String> {
    if source.extension().is_none_or(|ext| ext != "py") {
        return None;
    }
    let (Some(stem), Some(dir)) = (source.file_stem().and_then(|s| s.to_str()), source.parent())
    else {
        return None;
    };
    let cutoff = match which {
        StaleBytecode::All => None,
        StaleBytecode::NotNewerThanSource => {
            match tokio::fs::metadata(source).await.and_then(|m| m.modified()) {
                Ok(mtime) => Some(mtime),
                Err(_) => return None,
            }
        }
    };
    let cache = dir.join("__pycache__");
    match tokio::fs::symlink_metadata(&cache).await {
        Ok(meta) if meta.is_dir() => {}
        _ => return None,
    }
    let Ok(mut entries) = tokio::fs::read_dir(&cache).await else {
        return None;
    };
    let mut stale = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| is_bytecode_of(name, stem))
        {
            continue;
        }
        // `DirEntry::metadata` does not follow a symlink.
        let Ok(meta) = entry.metadata().await else {
            continue;
        };
        let newer = cutoff.is_some_and(|cutoff| meta.modified().is_ok_and(|m| m > cutoff));
        if meta.is_file() && !newer {
            stale.push(entry.path());
        }
    }
    if stale.is_empty() {
        return None;
    }
    let guard = DirWriteGuard::acquire(Some(&cache)).await;
    let mut failed = Vec::new();
    for path in stale {
        if let Err(e) = tokio::fs::remove_file(&path).await {
            if !is_missing_path(&e) {
                failed.push(format!("{}: {e}", path.display()));
            }
        }
    }
    guard.restore().await;
    (!failed.is_empty()).then(|| {
        format!(
            "{STALE_BYTECODE_NOT_REMOVED_MARKER} ({}); Python may keep running \
             the old code until it is deleted",
            failed.join(", ")
        )
    })
}

/// Whether `name` is CPython's cache file for module `stem`:
/// `<stem>.<tag>.pyc` or `<stem>.<tag>.opt-<N>.pyc` (PEP 3147 / PEP 488),
/// and not the bytecode of a dotted sibling such as `<stem>.x.py`.
fn is_bytecode_of(name: &str, stem: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(stem)
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".pyc"))
    else {
        return false;
    };
    match rest.split_once('.') {
        None => !rest.is_empty(),
        Some((tag, opt)) => !tag.is_empty() && opt.starts_with("opt-") && !opt.contains('.'),
    }
}

/// Guard that temporarily grants owner-write on a directory so the
/// stage+rename write path can create and move files inside it, then
/// restores the directory's original mode.
///
/// Go's module cache (and some Nix/Bazel layouts) mark package
/// directories read-only (`0o555`). Creating the `.socket-stage-*` file
/// and renaming it over the target both require write permission on the
/// directory, so we relax it for the duration of the write and put it
/// back exactly as we found it. [`DirWriteGuard::restore`] is a no-op
/// when nothing was changed (already-writable dir, missing dir, a
/// `set_permissions` failure, or non-Unix — where a directory's
/// read-only attribute does not gate file creation).
pub(crate) struct DirWriteGuard {
    #[cfg(unix)]
    relock: Option<(PathBuf, u32)>,
}

impl DirWriteGuard {
    /// A guard that changed nothing; [`DirWriteGuard::restore`] is a no-op.
    fn noop() -> Self {
        #[cfg(unix)]
        {
            Self { relock: None }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    pub(crate) async fn acquire(dir: Option<&Path>) -> Self {
        match dir {
            Some(dir) => match tokio::fs::metadata(dir).await {
                Ok(meta) => Self::from_metadata(dir, &meta).await,
                Err(_) => Self::noop(),
            },
            None => Self::noop(),
        }
    }

    /// [`DirWriteGuard::acquire`] for a caller that has already stat'ed
    /// `dir` — no second `metadata` call.
    async fn from_metadata(dir: &Path, meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            // Owner-write bit missing → relax it, remembering the original
            // mode so `restore` can re-lock the dir.
            if mode & 0o200 == 0 {
                let mut perms = meta.permissions();
                perms.set_mode(mode | 0o200);
                if tokio::fs::set_permissions(dir, perms).await.is_ok() {
                    return Self {
                        relock: Some((dir.to_path_buf(), mode)),
                    };
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (dir, meta);
        }
        Self::noop()
    }

    /// Blocking twin of [`DirWriteGuard::from_metadata`], for
    /// [`PackageWrite`].
    fn relax_blocking(dir: &Path, meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            if mode & 0o200 == 0
                && std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode | 0o200))
                    .is_ok()
            {
                return Self {
                    relock: Some((dir.to_path_buf(), mode)),
                };
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (dir, meta);
        }
        Self::noop()
    }

    pub(crate) async fn restore(self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some((dir, mode)) = self.relock {
                let _ =
                    tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).await;
            }
        }
    }

    /// Blocking twin of [`DirWriteGuard::restore`].
    fn restore_blocking(self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some((dir, mode)) = self.relock {
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
            }
        }
    }
}

/// Verify and apply patches for a single package.
///
/// For each file in `files`, this function:
/// 1. Verifies the file is ready to be patched (or already patched).
/// 2. If not dry_run, writes each file's patched bytes from its per-file
///    blob (`sources`), verified against `afterHash`.
/// 3. Returns a summary of what happened.
///
/// For npm packages, one on-disk `pkg_path` is not necessarily the only
/// physical home of `package@version`: pnpm and vlt materialize a separate
/// store copy per peer-dependency (or vlt modifier) combination
/// (`.pnpm/foo@1.0.0(react@17…)/` and `…(react@18…)/`, or
/// `.vlt/~npm~foo@1.0.0~peer.2/` and `~peer.3/`, are all real,
/// runtime-loaded dirs), and the purl-keyed resolver hands apply exactly
/// one primary path. After the primary succeeds, the same verify+patch
/// pipeline is re-run against every other physical copy — including when
/// the primary is AlreadyPatched, which is precisely the state a
/// single-copy apply left behind (patched primary, vulnerable twin). A
/// failed copy fails the whole result: claiming the CVE fixed while a
/// physical copy remains unpatched is the fail-open this closes. Each
/// copy's per-file records are merged into the returned `ApplyResult`
/// with the file qualified by the copy's path, so a write to a twin alone
/// still reports the package as applied (see
/// [`store_copies`](crate::patch::store_copies)).
pub async fn apply_package_patch(
    scope: crate::utils::repo_root::ReadScope,
    package_key: &str,
    pkg_path: &Path,
    files: &HashMap<String, PatchFileInfo>,
    sources: &PatchSources<'_>,
    dry_run: bool,
    policy: MismatchPolicy,
) -> ApplyResult {
    // One copy's engine runs behind a pointer: its future is the largest
    // of the chain, and every caller up to the command would otherwise
    // hold room for it in its own poll frame (see `boxed`).
    crate::patch::store_copies::fan_out(scope, package_key, pkg_path, |path| async move {
        let stage = if super::pnpm_cargo::is_entry(package_key, &path) {
            match super::pnpm_cargo::Stage::prepare(package_key, &path, dry_run).await {
                Ok(stage) => stage,
                Err(e) => {
                    let mut refused = ApplyResult::new(package_key, &path);
                    refused.fail(
                        ApplyFailureCause::SharedStore,
                        format!("Cannot prepare a private copy of pnpm's Cargo source: {e}"),
                    );
                    return refused;
                }
            }
        } else {
            None
        };
        let target = stage.as_ref().map_or(&path, |s| &s.source);
        let mut result = boxed(|| {
            apply_package_patch_at(scope, package_key, target, files, sources, dry_run, policy)
        })
        .await;
        if let Some(stage) = stage {
            result.package_path = path.display().to_string();
            if result.success {
                if let Err(e) = stage.publish().await {
                    result.files_patched.clear();
                    result.applied_via.clear();
                    result.sidecar = None;
                    result.fail(
                        ApplyFailureCause::WriteFailed,
                        format!("Cannot link the private copy of pnpm's Cargo source: {e}"),
                    );
                }
            }
        }
        result
    })
    .await
}

impl crate::patch::store_copies::CopyFold for ApplyResult {
    const VERB: &'static str = "patch";

    fn success(&self) -> bool {
        self.success
    }

    fn mark_failed(&mut self, copy: &Self) {
        // The first failure names the package's cause.
        if self.success {
            self.cause = copy.failure_cause();
        }
        self.success = false;
    }

    fn error_mut(&mut self) -> &mut Option<String> {
        &mut self.error
    }

    fn extend_files(&mut self, copy: &mut Self, qualify: &dyn Fn(&str) -> String) {
        for mut verified in copy.files_verified.drain(..) {
            // A successful copy's NotFound is a `--force` skip: like its
            // all-skipped note, it describes that copy alone and must not
            // turn an already-patched primary into a no-op "applied".
            if copy.success && verified.status == VerifyStatus::NotFound {
                continue;
            }
            verified.file = qualify(&verified.file);
            self.files_verified.push(verified);
        }
        for file in copy.files_patched.drain(..) {
            let qualified = qualify(&file);
            if let Some(via) = copy.applied_via.remove(&file) {
                self.applied_via.insert(qualified.clone(), via);
            }
            self.files_patched.push(qualified);
        }
    }
}

/// The substring every ownership advisory carries (see
/// [`PackageWrite::stage_write`]); the CLI's `ownership_not_restored`
/// warning keys on the same text.
pub const OWNERSHIP_NOT_RESTORED_MARKER: &str = "ownership could not be restored";

/// The substring every failed bytecode cleanup carries (see
/// [`remove_stale_bytecode`]); the CLI's `stale_bytecode_not_removed`
/// warning keys on the same text.
pub const STALE_BYTECODE_NOT_REMOVED_MARKER: &str = "could not remove stale Python bytecode";

/// The substring of the advisory that names the patch files `--force`
/// skipped because they are not on disk (see [`skipped_files_note`]); the
/// CLI's `patch_files_skipped` warning keys on the same text.
pub const FILES_SKIPPED_MARKER: &str = "not found on disk and skipped (--force)";

/// The advisory naming the files of `verified` that `--force` skipped (a
/// missing pre-existing file), `None` when it skipped none: a package that
/// is reported applied, or already patched, with a file left out says
/// which.
fn skipped_files_note(verified: &[VerifyResult]) -> Option<String> {
    let skipped: Vec<&str> = verified
        .iter()
        .filter(|v| v.status == VerifyStatus::NotFound)
        .map(|v| v.file.as_str())
        .collect();
    (!skipped.is_empty()).then(|| {
        format!(
            "{} patch file{} {FILES_SKIPPED_MARKER}: {}",
            skipped.len(),
            if skipped.len() == 1 { "" } else { "s" },
            skipped.join(", ")
        )
    })
}

/// The run-level warning codes a successful apply's or rollback's advisory
/// `note` (its `error` with `success: true`) carries, by marker. One note
/// can join several advisories with `"; "`.
pub fn advisory_warning_codes(note: &str) -> Vec<&'static str> {
    [
        (OWNERSHIP_NOT_RESTORED_MARKER, "ownership_not_restored"),
        (
            STALE_BYTECODE_NOT_REMOVED_MARKER,
            "stale_bytecode_not_removed",
        ),
        (FILES_SKIPPED_MARKER, "patch_files_skipped"),
    ]
    .into_iter()
    .filter(|(marker, _)| note.contains(marker))
    .map(|(_, code)| code)
    .collect()
}

/// The message of a new-file collision (see [`mark_new_file_collision`]).
pub const NEW_FILE_COLLISION_MESSAGE: &str =
    "File already exists, but the patch adds it as a new file (its content matches neither hash)";

/// A new-file entry (empty beforeHash) whose path already holds content
/// that is not the patched bytes is a mismatch like any other: the file
/// matches neither the patch's beforeHash (none) nor its afterHash
/// (CLI_CONTRACT "mismatch policy"). [`verify_file_patch`] reports it as
/// `Ready` (its callers only ask "can this be written?"); the apply engine
/// turns it into a `HashMismatch` with an empty `expected_hash`, so
/// `Strict` refuses it and explicit mismatch tolerance overwrites it with the
/// `content_mismatch_overwritten` warning instead of silently.
pub(crate) fn mark_new_file_collision(verify: &mut VerifyResult, file_info: &PatchFileInfo) {
    if file_info.before_hash.is_empty()
        && verify.status == VerifyStatus::Ready
        && verify.current_hash.is_some()
        && !verify.permissions_only
    {
        verify.status = VerifyStatus::HashMismatch;
        verify.message = Some(NEW_FILE_COLLISION_MESSAGE.to_string());
        verify.expected_hash = Some(String::new());
    }
}

/// A bin of an npm package holding the raw patched bytes with their CRLF
/// shebang, which a release before #1756 wrote over npm's form, can't be
/// run by `env`, so it is not patched yet: `Ready`, and the write puts it
/// in npm's form (#1791). [`verify_file_patch`] keeps calling it
/// `AlreadyPatched`, since a vendored tarball's staging copy rightly
/// holds those bytes.
async fn mark_crlf_bin_rewrite(
    package_key: &str,
    pkg_path: &Path,
    file_name: &str,
    file_info: &PatchFileInfo,
    verify: &mut VerifyResult,
) {
    // A bin that is also `Ready` for its permission bits is written in
    // npm's form by the same write, not replaced with the bytes it holds.
    if (verify.status == VerifyStatus::AlreadyPatched || verify.permissions_only)
        && verify.current_hash.as_deref() == Some(file_info.after_hash.as_str())
        && crate::patch::npm_bin::needs_fix(
            package_key,
            pkg_path,
            normalize_file_path(file_name),
            &file_info.after_hash,
        )
        .await
    {
        verify.status = VerifyStatus::Ready;
        verify.target_hash = Some(file_info.after_hash.clone());
        verify.permissions_only = false;
    }
}

/// Whether `apply` would rewrite `file_name` (a manifest key) of the
/// installed `package_key` copy at `pkg_path` although its bytes hash to
/// the patched content `file_info.after_hash`: an npm bin left with a
/// CRLF shebang `env` can't run (#1791). `apply --check` reports it as
/// not applied.
pub async fn needs_npm_bin_rewrite(
    package_key: &str,
    pkg_path: &Path,
    file_name: &str,
    file_info: &PatchFileInfo,
) -> bool {
    let normalized = normalize_file_path(file_name);
    is_safe_relative_subpath(normalized)
        && crate::patch::npm_bin::needs_fix(
            package_key,
            pkg_path,
            normalized,
            &file_info.after_hash,
        )
        .await
}

/// The single-copy apply engine behind [`apply_package_patch`]: verifies
/// and patches the package at exactly the one `pkg_path` it is given.
/// Whether every file of a patch already holds the patched bytes in the
/// copy at `pkg_path` (and the patch has files at all).
async fn every_file_already_patched(
    pkg_path: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> bool {
    if files.is_empty() {
        return false;
    }
    // A question about the copy's content: nothing is written to such a
    // build to clear a write bit, so an entry's `mode` is not read.
    for (file_name, file_info) in files {
        if verify_file_content(pkg_path, file_name, file_info)
            .await
            .status
            != VerifyStatus::AlreadyPatched
        {
            return false;
        }
    }
    true
}

/// Why [`stage_held_bytes`] staged nothing. The package write is closed
/// either way.
enum HeldBytesError {
    /// The file could not be read, or no longer holds the bytes it was
    /// verified to hold.
    Read(String),
    Stage(PackageWriteError),
}

/// Stage `file_name` with the bytes it holds, under `mode`: the write of a
/// file that is `Ready` for its permission bits alone
/// ([`VerifyResult::permissions_only`]). `verified_hash` is the hash of
/// the bytes verification found there.
///
/// A plain function that boxes its future: the engine awaits it at one
/// place, so its reads and its stage are no part of the engine's poll
/// frame, which every in-place apply carries.
fn stage_held_bytes<'a>(
    write: PackageWrite,
    pkg_path: &'a Path,
    file_name: &'a str,
    mode: Option<&'a FileMode>,
    verified_hash: Option<&'a str>,
) -> futures_util::future::BoxFuture<'a, Result<(PackageWrite, Option<String>), HeldBytesError>> {
    Box::pin(async move {
        let path = pkg_path.join(normalize_file_path(file_name));
        let held = match read_regular_to_bytes(&path).await {
            Ok(bytes) => bytes,
            Err(e) => {
                abort_package(write).await;
                return Err(HeldBytesError::Read(e.to_string()));
            }
        };
        let hash = compute_git_sha256_from_bytes(&held);
        if Some(hash.as_str()) != verified_hash {
            abort_package(write).await;
            return Err(HeldBytesError::Read(
                "the file changed while it was being patched".to_string(),
            ));
        }
        let change = FileChange::Write {
            content: held,
            hash,
            mode: mode.cloned(),
        };
        stage_change(write, pkg_path, file_name, change)
            .await
            .map_err(HeldBytesError::Stage)
    })
}

async fn apply_package_patch_at(
    scope: crate::utils::repo_root::ReadScope,
    package_key: &str,
    pkg_path: &Path,
    files: &HashMap<String, PatchFileInfo>,
    sources: &PatchSources<'_>,
    dry_run: bool,
    policy: MismatchPolicy,
) -> ApplyResult {
    let mut result = ApplyResult::new(package_key, pkg_path);

    // A package dir that resolves into a store other projects link to
    // (PDM's symlink cache, pnpm's global virtual store) is not ours to
    // patch: the rename below would land in the shared dir and patch every
    // project using it. Refused in every state, dry run and already-patched
    // included, so this project never records the shared copy as its patch.
    if let Some(store) = crate::patch::shared_store::shared_store_of_patch_dirs(
        scope,
        pkg_path,
        files.keys().map(String::as_str),
    )
    .await
    {
        // A pnpm crate dry run validated the link and Cargo.lock in
        // Stage::prepare. It verifies the shared bytes without copying
        // or writing them. A wet run reaches here only on the copy.
        let preview = dry_run
            && store.kind == super::shared_store::SharedStoreKind::PnpmCrate
            && super::pnpm_cargo::is_entry(package_key, pkg_path);
        if !preview {
            result.fail(ApplyFailureCause::SharedStore, store.refusal("patch"));
            return result;
        }
    }

    // A record with a file mode this release cannot read is not one it can
    // apply: the file could not be told patched afterwards. Refused before
    // anything is verified or written, whatever the files hold, so no
    // mismatch policy (`--force` included) writes any of its files.
    if let Some((file_name, mode)) = unreadable_mode_entry(files) {
        let message = unreadable_mode_message(mode);
        result.fail(
            ApplyFailureCause::Coded(UNREADABLE_FILE_MODE),
            format!("Cannot apply patch: {file_name} - {message}"),
        );
        result.files_verified.push(VerifyResult {
            file: file_name.clone(),
            status: VerifyStatus::UnreadableMode,
            message: Some(message),
            current_hash: None,
            expected_hash: None,
            target_hash: None,
            permissions_only: false,
        });
        return result;
    }

    // A copy conda built is patched only as the PyPI release the patch was
    // made from (see `conda_copy`): never a compiled build, and never by
    // overwriting a file that is not the release's. Refused before anything
    // is written, dry run included, and no flag relaxes it: `--force` and
    // `--allow-patch-conflicts` consent to losing local changes, not to
    // writing another distribution's files into this one, so they act as
    // the default policy here (content an earlier Socket patch wrote still
    // gives way to its update). `--strict` stays as strict as it is.
    let mut conda_copy = false;
    let policy = match crate::patch::conda_copy::conda_build(package_key, pkg_path).await {
        Some(build) => {
            conda_copy = true;
            let refused =
                crate::patch::conda_copy::refusal_for(&build, package_key, pkg_path, files);
            // A copy that already holds the patch (an earlier release
            // applied it) has nothing written to it: it is reported as
            // patched, which is what its files are.
            if let Some(refused) = refused {
                if !every_file_already_patched(pkg_path, files).await {
                    // A compiled build is one a command skips, with this
                    // text as its warning. Any other refusal fails the
                    // copy on every run, so it says how to drop the record.
                    result.cause = Some(ApplyFailureCause::CondaBuild);
                    result.error = Some(if build.unsupported(pkg_path).is_some() {
                        refused
                    } else {
                        format!(
                            "{refused}; `socket-patch remove {}` drops its record",
                            crate::utils::purl::strip_purl_qualifiers(package_key)
                        )
                    });
                    return result;
                }
            }
            match policy {
                MismatchPolicy::Warn | MismatchPolicy::Force => MismatchPolicy::SocketContent,
                strict_or_default => strict_or_default,
            }
        }
        None => policy,
    };
    // A conda copy's permission bits are conda's, not the PyPI release's
    // the record was made from, and a compiled build is never written to:
    // such a copy takes the record's content and no `mode`.
    let content_only;
    let files = if conda_copy {
        content_only = without_modes(files);
        &*content_only
    } else {
        files
    };

    // A PyPI record never creates a copy's metadata directory: a file it
    // adds under a `.dist-info` the copy does not have (its build named
    // the directory otherwise) would leave a second, empty-of-metadata
    // distribution beside the copy. Refused before anything is verified
    // or written, dry run included, under every mismatch policy. Asked
    // after the conda rule, whose refusal is the one a command skips on,
    // and only of a record whose every path the loop below accepts.
    if let Some((file_name, dir)) =
        crate::patch::pypi_wheel::adds_metadata_directory(package_key, pkg_path, files).await
    {
        let message = format!(
            "this copy has no {dir} directory (its build names its metadata directory \
             otherwise), and a patch does not create one"
        );
        result.fail(
            ApplyFailureCause::FileNotFound,
            format!("Cannot apply patch: {file_name} - {message}"),
        );
        result.files_verified.push(VerifyResult {
            file: file_name.to_string(),
            status: VerifyStatus::NotFound,
            message: Some(message),
            current_hash: None,
            expected_hash: None,
            target_hash: None,
            permissions_only: false,
        });
        return result;
    }

    // First, verify all files
    for (file_name, file_info) in files_in_order(files) {
        // SECURITY: reject any manifest key that would escape the package dir
        // (absolute path or `..`). Abort the whole package apply before any
        // disk write — NOT skippable by `--force`, since a path escape is never
        // a legitimate patch target.
        if !is_safe_relative_subpath(normalize_file_path(file_name)) {
            result.fail(
                ApplyFailureCause::UnsafePath,
                format!(
                    "Refusing patch with unsafe file path (escapes package directory): {file_name}"
                ),
            );
            return result;
        }
        if crate::utils::containment::in_git_dir(Path::new(normalize_file_path(file_name))) {
            result.fail(
                ApplyFailureCause::UnsafePath,
                format!(
                    "Refusing patch with unsafe file path (inside a .git directory): {file_name}"
                ),
            );
            return result;
        }

        let mut verify_result = verify_file_patch(pkg_path, file_name, file_info).await;
        mark_new_file_collision(&mut verify_result, file_info);
        mark_crlf_bin_rewrite(
            package_key,
            pkg_path,
            file_name,
            file_info,
            &mut verify_result,
        )
        .await;

        if verify_result.status != VerifyStatus::Ready
            && verify_result.status != VerifyStatus::AlreadyPatched
        {
            // npm's LF-shebang form of a Socket blob (see `npm_bin`) is
            // Socket content too.
            let socket_content = || async {
                is_socket_content(sources, verify_result.current_hash.as_deref()).await || {
                    let path = pkg_path.join(normalize_file_path(file_name));
                    let source = crate::patch::npm_bin::source_hash(&path).await;
                    is_socket_content(sources, source.as_deref()).await
                }
            };
            let policy = match policy {
                MismatchPolicy::SocketContent
                    if verify_result.status == VerifyStatus::HashMismatch
                        && socket_content().await =>
                {
                    MismatchPolicy::Warn
                }
                policy => policy,
            };
            match (verify_result.status, policy) {
                // Mismatch explicitly tolerated (warn + force): promote to Ready.
                // The promoted result KEEPS `expected_hash`/`current_hash`
                // — the signature callers use to surface the warning. The
                // blob source is hash-gated to afterHash.
                (VerifyStatus::HashMismatch, MismatchPolicy::Warn | MismatchPolicy::Force) => {
                    verify_result.status = VerifyStatus::Ready;
                }
                // Force only: skip missing pre-existing files.
                (VerifyStatus::NotFound, MismatchPolicy::Force) => {
                    result.files_verified.push(verify_result);
                    continue;
                }
                _ => {
                    let msg = verify_result
                        .message
                        .clone()
                        .unwrap_or_else(|| format!("{:?}", verify_result.status));
                    result.fail(
                        match verify_result.status {
                            VerifyStatus::NotFound => ApplyFailureCause::FileNotFound,
                            VerifyStatus::UnreadableMode => {
                                ApplyFailureCause::Coded(UNREADABLE_FILE_MODE)
                            }
                            _ => ApplyFailureCause::HashMismatch,
                        },
                        format!("Cannot apply patch: {} - {}", verify_result.file, msg),
                    );
                    result.files_verified.push(verify_result);
                    return result;
                }
            }
        }

        result.files_verified.push(verify_result);
    }

    // An earlier run that was interrupted may have left stages behind.
    if !dry_run {
        sweep_stale_stages(pkg_path, files, STALE_STAGE_AGE).await;
    }

    // A file an earlier run already patched may still have bytecode
    // compiled from the unpatched source beside it (written by a release
    // without the #819 fix, or a run that stopped between the rename and
    // the cleanup). Drop whatever predates the source.
    // Its warnings ride `error` (with `success: true`) on every exit below.
    let mut bytecode_warnings: Vec<String> = Vec::new();
    if !dry_run {
        for v in &result.files_verified {
            if v.status == VerifyStatus::AlreadyPatched {
                let source = pkg_path.join(normalize_file_path(&v.file));
                bytecode_warnings.extend(
                    remove_stale_bytecode(&source, StaleBytecode::NotNewerThanSource).await,
                );
            }
        }
    }
    let join_notes = |notes: Vec<String>| (!notes.is_empty()).then(|| notes.join("; "));
    // The files an earlier run already patched, each with the hash the
    // patch record gives the bytes it replaced: what a PyPI `RECORD` row of
    // one may still describe (see `sidecars::pypi_record`).
    let already_patched: Vec<(String, String)> = result
        .files_verified
        .iter()
        .filter(|v| v.status == VerifyStatus::AlreadyPatched)
        .filter_map(|v| Some((v.file.clone(), files.get(&v.file)?.before_hash.clone())))
        .collect();
    let is_pypi = crate::crawlers::Ecosystem::from_purl(package_key)
        == Some(crate::crawlers::Ecosystem::Pypi);

    // Check if all files are either already patched or not found (force
    // mode skip).
    let all_done_or_skipped = result
        .files_verified
        .iter()
        .all(|v| v.status == VerifyStatus::AlreadyPatched || v.status == VerifyStatus::NotFound);

    if all_done_or_skipped {
        // This run writes nothing, so it never reaches the sidecar fixup
        // below. The sidecars of the files an earlier run patched are
        // still brought in line with them: that run may have died after
        // its last rename, and then cargo refuses the crate while every
        // file reads as patched. A sidecar that cannot be fixed fails the
        // package: its files are patched, but it is not usable as patched.
        if !dry_run && is_pypi {
            // A `RECORD` that cannot be repaired never fails the package.
            let (sidecar, warning) = boxed(|| {
                crate::patch::sidecars::pypi_record::recheck(
                    package_key,
                    pkg_path,
                    &already_patched,
                    sources,
                    false,
                )
            })
            .await;
            result.sidecar = sidecar;
            bytecode_warnings.extend(warning);
        } else if !dry_run {
            let keys: Vec<String> = already_patched
                .iter()
                .map(|(file, _)| file.clone())
                .collect();
            result.sidecar = boxed(|| {
                crate::patch::sidecars::recheck(
                    package_key,
                    pkg_path,
                    &keys,
                    false,
                    "sidecar fixup failed (the files are already patched)",
                )
            })
            .await;
            if let Some(why) = result.sidecar.as_ref().and_then(|s| s.fixup_failure()) {
                let why = why.to_string();
                result.fail(ApplyFailureCause::SidecarFailed, why);
                return result;
            }
        }
        result.success = true;
        // Some or all files were not found but skipped via --force: the
        // note names them.
        let mut notes: Vec<String> = skipped_files_note(&result.files_verified)
            .into_iter()
            .collect();
        notes.extend(bytecode_warnings);
        // Nothing was written, so this run applied nothing: with the
        // skipped files out of the verified list the package reads as what
        // it is, already patched as far as `--force` goes, instead of as
        // an apply that wrote no file (the fan-out drops a store copy's
        // skips for the same reason).
        if !dry_run
            && result
                .files_verified
                .iter()
                .any(|v| v.status == VerifyStatus::AlreadyPatched)
        {
            result
                .files_verified
                .retain(|v| v.status != VerifyStatus::NotFound);
        }
        result.error = join_notes(notes);
        return result;
    }

    // If dry run, stop here
    if dry_run {
        result.success = true;
        return result;
    }

    // Maven `~/.m2` checksum files can only be judged against the
    // PRE-patch bytes, so they are read before anything is written (see
    // `sidecars::maven`). A Gradle hash dir has none. A PyPI `RECORD` row
    // likewise: it is rewritten only when it describes the bytes the patch
    // replaces (see `sidecars::pypi_record`).
    let to_write: Vec<String> = result
        .files_verified
        .iter()
        .filter(|v| v.status == VerifyStatus::Ready)
        .map(|v| v.file.clone())
        .collect();
    let maven_pre = if package_key.starts_with("pkg:maven/")
        && !crate::patch::sidecars::maven::is_gradle_hash_dir(pkg_path)
    {
        Some(crate::patch::sidecars::maven::snapshot(pkg_path, &to_write).await)
    } else {
        None
    };
    let mut pypi_pre = boxed(|| {
        crate::patch::sidecars::pypi_record::snapshot(
            package_key,
            pkg_path,
            &to_write,
            &already_patched,
        )
    })
    .await;

    // Advisory notes from writes that committed but could not keep an
    // owner or clean up after themselves (see `apply_file_patch_at`);
    // reported on `error` alongside `success` — the success-with-note shape
    // the `--force` skip uses.
    let mut warnings: Vec<String> = bytecode_warnings;

    // A write failure (a corrupt blob, EACCES on a stage, ENOSPC, a refused
    // rename) fails the package with every file as it was. It names the
    // file; a Windows daemon holding a cached jar open gets the advisory
    // that says which process to stop instead of a bare sharing violation.
    let write_failed = |result: &mut ApplyResult, e: PackageWriteError| {
        if let Some(file) = &e.file {
            let target = pkg_path.join(normalize_file_path(file));
            if package_key.starts_with("pkg:maven/")
                && crate::patch::sidecars::maven::is_locked_by_daemon(&e.source, &target)
            {
                result.sidecar = Some(crate::patch::sidecars::SidecarRecord {
                    purl: package_key.to_string(),
                    ecosystem: "maven".to_string(),
                    files: Vec::new(),
                    advisory: Some(crate::patch::sidecars::maven::locked_by_daemon_advisory(
                        &target,
                    )),
                });
            }
        }
        result.fail(
            ApplyFailureCause::WriteFailed,
            format!(
                "Cannot apply patch: {}{}{}",
                e.file.map(|file| format!("{file} - ")).unwrap_or_default(),
                e.source,
                not_restored_note(&e.not_restored)
            ),
        );
    };

    // Stage every file that needs writing before the first is renamed into
    // place: a blob that cannot be read or does not hold its hash's bytes,
    // or a directory that cannot take a stage, stops the package with
    // nothing changed. Single copy: the public `apply_package_patch`
    // wrapper fans out to pnpm peer-variant copies itself, with per-copy
    // verification.
    let ready: std::collections::HashSet<&str> = result
        .files_verified
        .iter()
        .filter(|v| v.status == VerifyStatus::Ready)
        .map(|v| v.file.as_str())
        .collect();
    // Files holding the patched bytes already, `Ready` for their
    // permission bits alone (see `verify_file_patch`), with the hash of
    // the bytes they were verified to hold.
    let permissions_only: HashMap<&str, Option<&str>> = result
        .files_verified
        .iter()
        .filter(|v| v.status == VerifyStatus::Ready && v.permissions_only)
        .map(|v| (v.file.as_str(), v.current_hash.as_deref()))
        .collect();
    let mut write = PackageWrite::new();
    let mut written: Vec<(&String, AppliedVia)> = Vec::new();
    for (file_name, file_info) in files_in_order(files) {
        if !ready.contains(file_name.as_str()) {
            continue;
        }
        let normalized = normalize_file_path(file_name);

        // A file whose bytes are the patched ones is replaced with the
        // bytes it holds, in the form it holds them (npm's LF-shebang bin
        // included): the stage and rename change its permission bits
        // alone, and no blob is needed for it.
        if let Some(verified_hash) = permissions_only.get(file_name.as_str()) {
            let staged = stage_held_bytes(
                write,
                pkg_path,
                file_name,
                file_info.mode.as_ref(),
                *verified_hash,
            )
            .await;
            write = match staged {
                Ok((write, warning)) => {
                    warnings.extend(warning);
                    write
                }
                Err(HeldBytesError::Stage(e)) => {
                    write_failed(&mut result, e);
                    return result;
                }
                Err(HeldBytesError::Read(why)) => {
                    result.fail(
                        ApplyFailureCause::WriteFailed,
                        format!("Cannot apply patch: {file_name} - {why}"),
                    );
                    return result;
                }
            };
            written.push((file_name, AppliedVia::Permissions));
            continue;
        }

        // Resolve the patched bytes: the in-memory blob overlay first (the
        // vendor flows stage there, so vendoring writes no `.socket/blobs`
        // entries), then the on-disk blob, which must hold the bytes its
        // name promises.
        let patched_content: Cow<'_, [u8]> = if let Some(bytes) =
            sources.mem_blobs.and_then(|m| m.get(&file_info.after_hash))
        {
            Cow::Borrowed(bytes.as_slice())
        } else {
            let blob = read_blob(sources.blobs_path, &file_info.after_hash)
                .await
                .map_err(|msg| (ApplyFailureCause::BlobMissing, msg))
                .and_then(|bytes| {
                    let hash = compute_git_sha256_from_bytes(&bytes);
                    if hash == file_info.after_hash {
                        return Ok(bytes);
                    }
                    Err((
                        ApplyFailureCause::BlobCorrupt,
                        corrupt_blob_error(&sources.blobs_path.join(&file_info.after_hash), &hash),
                    ))
                });
            match blob {
                Ok(bytes) => Cow::Owned(bytes),
                Err((cause, msg)) => {
                    abort_package(write).await;
                    result.fail(cause, format!("Cannot apply patch: {file_name} - {msg}"));
                    return result;
                }
            }
        };

        // A bin npm installed with an LF shebang gets the patched bytes in
        // that form too (see `npm_bin`).
        let (content, hash) = match crate::patch::npm_bin::form_for_write(
            package_key,
            pkg_path,
            normalized,
            &file_info.before_hash,
            patched_content,
            &file_info.after_hash,
        )
        .await
        {
            Ok(write) => write,
            Err(e) => {
                abort_package(write).await;
                result.fail(
                    ApplyFailureCause::WriteFailed,
                    format!("Cannot apply patch: {file_name} - {e}"),
                );
                return result;
            }
        };

        if let Some(pre) = &mut pypi_pre {
            pre.will_hold(file_name, &content);
        }
        let change = FileChange::Write {
            content: content.into_owned(),
            hash,
            mode: file_info.mode.clone(),
        };
        write = match stage_change(write, pkg_path, file_name, change).await {
            Ok((write, warning)) => {
                warnings.extend(warning);
                write
            }
            Err(e) => {
                write_failed(&mut result, e);
                return result;
            }
        };
        written.push((file_name, AppliedVia::Blob));
    }

    // The files whose sidecar entries are brought in line: the ones this
    // run writes, and the ones verified `AlreadyPatched`. A previous apply
    // that stopped partway left those patched on disk but never reached
    // its sidecars, so their entries (e.g. `.cargo-checksum.json` hashes)
    // are still pre-patch. They exist at their after-hash, so rehashing
    // changes nothing in the common already-synced case.
    let fixup_files: Vec<String> = written
        .iter()
        .map(|(file, _)| (*file).clone())
        .chain(already_patched.iter().map(|(file, _)| file.clone()))
        .collect();
    // A PyPI `RECORD` goes into this same write, behind the files: one
    // device flush covers them all, and a `RECORD` that cannot be renamed
    // fails nothing (see `sidecars::pypi_record`).
    let mut record_plan = None;
    if let Some(pre) = &pypi_pre {
        let mut plan = boxed(|| {
            crate::patch::sidecars::pypi_record::plan(
                package_key,
                pkg_path,
                &fixup_files,
                pre,
                Some(sources),
            )
        })
        .await;
        write = boxed(|| plan.stage(write, &mut warnings)).await;
        record_plan = Some(plan);
    }

    let write = match commit_package(write).await {
        Ok(write) => write,
        Err(e) => {
            write_failed(&mut result, e);
            return result;
        }
    };
    // Ecosystem sidecar fixup, before the write is closed. A sidecar that
    // cannot be brought in line fails the package, and the files just
    // written are put back: patched files under a sidecar that describes
    // other bytes are neither state (cargo refuses to build such a crate).
    // The failure also rides a `SidecarRecord` carrying
    // `SidecarAdvisoryCode::SidecarFixupFailed`, so consumers see one
    // shape whether the fixup succeeded, was advisory-only, or failed.
    // (A PyPI `RECORD` is not such a sidecar: nothing refuses to import a
    // module over a stale row. It was renamed with the files, or was not,
    // and neither fails the package.)
    if let Some(plan) = record_plan {
        result.sidecar = plan.applied(package_key, pkg_path, write.optional_failure());
    } else {
        use crate::patch::sidecars::{
            dispatch_fixup_with, dispatch_rollback_fixup, fixup_failed_record, maven,
        };
        let fixed =
            boxed(|| dispatch_fixup_with(package_key, pkg_path, &fixup_files, maven_pre.as_ref()))
                .await;
        match fixed {
            Ok(record) => result.sidecar = record,
            Err(e) => {
                let not_restored = undo_package(write).await;
                // Whatever the failed fixup had already rewritten is put
                // back in line with the restored files. Best-effort.
                let _ = dispatch_rollback_fixup(package_key, pkg_path, &fixup_files).await;
                if let Some(pre) = &maven_pre {
                    let _ = maven::resync(pkg_path, pre).await;
                }
                let message = if not_restored.is_empty() {
                    format!("sidecar fixup failed (the patched files were put back): {e}")
                } else {
                    format!(
                        "sidecar fixup failed: {e}{}",
                        not_restored_note(&not_restored)
                    )
                };
                result.fail(
                    ApplyFailureCause::SidecarFailed,
                    format!("Cannot apply patch: {message}"),
                );
                result.sidecar = Some(fixup_failed_record(package_key, message));
                return result;
            }
        }
    }

    for (file_name, via) in written {
        // A rewritten `.py` file can't be trusted to invalidate its
        // bytecode (#819): drop it so the next import compiles the new
        // source. One replaced with the bytes it held (its permission
        // bits alone changed) is still what its bytecode was compiled from.
        if via == AppliedVia::Blob {
            let source = pkg_path.join(normalize_file_path(file_name));
            warnings.extend(remove_stale_bytecode(&source, StaleBytecode::All).await);
        }
        result.files_patched.push(file_name.clone());
        result.applied_via.insert(file_name.clone(), via);
    }
    warnings.extend(finish_package(write).await);
    // Files `--force` skipped are named beside the ones just written.
    warnings.splice(0..0, skipped_files_note(&result.files_verified));

    result.error = join_notes(warnings);
    result.success = true;
    result
}

/// Whether `verified`, the verify result of a file of the gem record
/// `key`, shows an earlier Socket patch on a copy of the record's own
/// platform: the file matches neither hash of the record, its content is
/// a blob Socket stored, and the gemspec of the copy at `pkg_path` names
/// the platform the record was written for
/// ([`copy_is_of_record_platform`](crate::patch::gem_ext::copy_is_of_record_platform)).
///
/// A release variant is matched to a copy by a file it replaces
/// ([`select_installed_variants`]), which cannot match once an earlier
/// patch for the same release rewrote that file. For such a copy `apply`
/// asks this instead, and hands the record to [`apply_package_patch`],
/// whose [`MismatchPolicy::SocketContent`] writes the newer patch over
/// the earlier one. The stored blob alone never admits a record: it says
/// who wrote the bytes, not which distribution the copy is.
pub async fn gem_copy_holds_earlier_patch(
    pkg_path: &Path,
    key: &str,
    verified: &VerifyResult,
    sources: &PatchSources<'_>,
) -> bool {
    use crate::crawlers::types::Ecosystem;
    verified.status == VerifyStatus::HashMismatch
        && Ecosystem::from_purl(key) == Some(Ecosystem::Gem)
        && is_socket_content(sources, verified.current_hash.as_deref()).await
        && crate::patch::gem_ext::copy_is_of_record_platform(pkg_path, key).await
}

/// Whether `hash` (a file's current content hash) names a blob Socket
/// stored: content some Socket patch wrote, not a local edit.
///
/// Stored means anywhere a run reads patch files from: the in-memory
/// blobs, `blobs_path`, or the legacy folder beside it
/// ([`PatchSources::legacy_blobs_path`]). A project in the older commit
/// layout holds an earlier patch's file only in that folder, and `apply`
/// patched the tree from it, so a newer patch goes over that output as it
/// does over one applied from `blobs_path`. The legacy entry counts on
/// the terms a run reads it on ([`read_legacy_blob`]): a regular file,
/// not a link, whose bytes hash to its name.
///
/// [`read_legacy_blob`]: crate::api::blob_fetcher::read_legacy_blob
async fn is_socket_content(sources: &PatchSources<'_>, hash: Option<&str>) -> bool {
    let Some(hash) = hash.filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return false;
    };
    if sources.mem_blobs.is_some_and(|m| m.contains_key(hash))
        || tokio::fs::symlink_metadata(sources.blobs_path.join(hash))
            .await
            .is_ok_and(|m| m.is_file())
    {
        return true;
    }
    match sources.legacy_blobs_path() {
        Some(legacy) => crate::api::blob_fetcher::read_legacy_blob(&legacy, hash)
            .await
            .is_some(),
        None => false,
    }
}

/// The on-disk blob source — read `blobs_path/<hash>` fail-closed.
///
/// SECURITY: `hash` comes from a committed `.socket/manifest.json` that the
/// CI `apply` step applies without user action, so it is validated as a blob
/// hash before it is joined (no traversal, no absolute path), and the
/// directory ENTRY must be a regular file ([`read_blob_entry`]): a symlink
/// planted at `blobs/<hash>` must not carry the read out of the blobs
/// directory (an out-of-tree read whose hash-mismatch error would leak the
/// target's content hash), and a FIFO or device must not hang or flood it.
/// The error is the user-facing message.
async fn read_blob(blobs_path: &Path, hash: &str) -> Result<Vec<u8>, String> {
    if !is_valid_blob_hash(hash) {
        return Err(format!(
            "Refusing to read blob with invalid hash {hash:?} (expected 64 hex chars)"
        ));
    }
    read_blob_entry(&blobs_path.join(hash)).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            format!("Blob is not a regular file: {hash}")
        } else {
            format!("Failed to read blob {hash}: {e}")
        }
    })
}

/// Read a blobs-directory entry that must be a regular file: the ENTRY is
/// `lstat`ed first (a symlink is refused, never followed), then the open
/// goes through the FIFO-safe reader. A non-regular entry fails with
/// `InvalidInput`; every other error keeps its kind (`NotFound` for a
/// missing blob). Shared with rollback's before-blob read.
pub(crate) async fn read_blob_entry(blob_path: &Path) -> std::io::Result<Vec<u8>> {
    let path = blob_path.to_path_buf();
    crate::utils::fs::asyncify(move || read_blob_entry_sync(&path)).await
}

/// Keep the entry check and the regular-file read on the same worker.
pub(crate) fn read_blob_entry_sync(blob_path: &Path) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(blob_path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", blob_path.display()),
        ));
    }
    crate::utils::fs::read_regular_to_bytes_sync(blob_path)
}

#[cfg(all(test, unix))]
#[path = "apply_file_mode_tests.rs"]
mod file_mode_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;

    fn result_with(success: bool, statuses: &[VerifyStatus]) -> ApplyResult {
        ApplyResult {
            package_key: "pkg:npm/a@1.0.0".to_string(),
            package_path: "/tmp/a".to_string(),
            success,
            files_verified: statuses
                .iter()
                .map(|&status| VerifyResult {
                    file: "package/index.js".to_string(),
                    status,
                    message: None,
                    current_hash: None,
                    expected_hash: None,
                    target_hash: None,
                    permissions_only: false,
                })
                .collect(),
            files_patched: Vec::new(),
            applied_via: HashMap::new(),
            error: None,
            sidecar: None,
            cause: None,
        }
    }

    /// A success has no cause; a failure that set none is `unclassified`,
    /// whatever its files say; a set cause wins.
    #[test]
    fn failure_cause_is_the_one_set_never_a_guess() {
        assert_eq!(
            result_with(true, &[VerifyStatus::HashMismatch]).failure_cause(),
            None
        );
        assert_eq!(
            result_with(false, &[VerifyStatus::Ready, VerifyStatus::HashMismatch]).failure_cause(),
            Some(ApplyFailureCause::Unclassified)
        );
        assert_eq!(
            result_with(false, &[VerifyStatus::NotFound]).failure_cause(),
            Some(ApplyFailureCause::Unclassified)
        );
        assert_eq!(
            result_with(false, &[VerifyStatus::Ready]).failure_cause(),
            Some(ApplyFailureCause::Unclassified)
        );
        let mut set = result_with(false, &[VerifyStatus::HashMismatch]);
        set.cause = Some(ApplyFailureCause::WriteFailed);
        assert_eq!(set.failure_cause(), Some(ApplyFailureCause::WriteFailed));
    }

    /// A store copy that fails fails its package under the copy's cause.
    #[test]
    fn a_failed_store_copy_gives_its_package_its_cause() {
        use crate::patch::store_copies::CopyFold;
        let mut primary = result_with(true, &[VerifyStatus::Ready]);
        let mut copy = result_with(false, &[VerifyStatus::Ready]);
        copy.cause = Some(ApplyFailureCause::BlobCorrupt);
        primary.mark_failed(&copy);
        assert!(!primary.success);
        assert_eq!(
            primary.failure_cause(),
            Some(ApplyFailureCause::BlobCorrupt)
        );
        // A second failed copy does not replace the first one's cause.
        let mut other = result_with(false, &[VerifyStatus::HashMismatch]);
        other.cause = None;
        primary.mark_failed(&other);
        assert_eq!(
            primary.failure_cause(),
            Some(ApplyFailureCause::BlobCorrupt)
        );
    }

    /// Every cause has its own code.
    #[test]
    fn failure_cause_codes_are_distinct() {
        let all = [
            ApplyFailureCause::HashMismatch,
            ApplyFailureCause::FileNotFound,
            ApplyFailureCause::UnsafePath,
            ApplyFailureCause::SharedStore,
            ApplyFailureCause::CondaBuild,
            ApplyFailureCause::BlobMissing,
            ApplyFailureCause::BlobCorrupt,
            ApplyFailureCause::WriteFailed,
            ApplyFailureCause::SidecarFailed,
            ApplyFailureCause::NoMatchingVariant,
            ApplyFailureCause::Coded("gradle_copy_unexpected_bytes"),
            ApplyFailureCause::Unclassified,
        ];
        let codes: std::collections::HashSet<&str> = all.iter().map(|c| c.as_str()).collect();
        assert_eq!(codes.len(), all.len());
    }

    #[test]
    fn test_normalize_file_path_with_prefix() {
        assert_eq!(
            normalize_file_path("package/lib/server.js"),
            "lib/server.js"
        );
    }

    #[test]
    fn test_normalize_file_path_without_prefix() {
        assert_eq!(normalize_file_path("lib/server.js"), "lib/server.js");
    }

    #[test]
    fn test_normalize_file_path_just_prefix() {
        assert_eq!(normalize_file_path("package/"), "");
    }

    #[test]
    fn test_normalize_file_path_package_not_prefix() {
        // "package" without trailing "/" should NOT be stripped
        assert_eq!(
            normalize_file_path("packagefoo/bar.js"),
            "packagefoo/bar.js"
        );
    }

    #[test]
    fn test_is_safe_relative_subpath() {
        // Legitimate manifest keys (post-normalize) are accepted.
        for ok in [
            "six.py",
            "index.js",
            "lib/server.js",
            "pydantic_ai/models/openai.py",
            "./a.py",
        ] {
            assert!(is_safe_relative_subpath(ok), "should accept {ok:?}");
        }
        // Path escapes are rejected on every platform.
        for bad in [
            "../etc/passwd",
            "../../home/u/.bashrc",
            "/etc/passwd",
            "a/../../b",
            "foo/..",
            "",
            "with\0null",
            "/",
        ] {
            assert!(!is_safe_relative_subpath(bad), "should reject {bad:?}");
        }
        // Windows drive/UNC prefixes are absolute only on Windows (on Unix a
        // backslash is an ordinary filename char, so the path stays under the
        // package dir and is harmless).
        #[cfg(windows)]
        for bad in ["\\\\server\\share\\x", "C:\\Windows\\x"] {
            assert!(!is_safe_relative_subpath(bad), "should reject {bad:?}");
        }
        // The `package/`-prefixed escape:
        // `package//etc/passwd` normalizes to `/etc/passwd`.
        assert!(!is_safe_relative_subpath(normalize_file_path(
            "package//etc/passwd"
        )));
    }

    #[tokio::test]
    async fn test_apply_file_patch_rejects_escaping_path() {
        // apply_file_patch_at must refuse to write outside the package dir even if
        // the (attacker-chosen) content hashes to the declared afterHash.
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("site-packages");
        tokio::fs::create_dir_all(&pkg).await.unwrap();
        let content = b"pwned\n";
        let after = compute_git_sha256_from_bytes(content);
        for key in ["../escape.txt", "../../etc/whatever", "/abs/whatever"] {
            let res = apply_file_patch_at(&pkg, key, content, &after).await;
            assert!(res.is_err(), "must reject {key:?}");
            assert!(
                res.unwrap_err().to_string().contains("Unsafe patch path"),
                "wrong error for {key:?}"
            );
        }
        // Nothing was written outside the package dir.
        assert!(!dir.path().join("escape.txt").exists());
    }

    #[tokio::test]
    async fn test_verify_file_patch_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let file_info = PatchFileInfo {
            before_hash: "aaa".to_string(),
            after_hash: "bbb".to_string(),
            mode: None,
        };

        let result = verify_file_patch(dir.path(), "nonexistent.js", &file_info).await;
        assert_eq!(result.status, VerifyStatus::NotFound);
    }

    #[tokio::test]
    async fn test_verify_file_patch_ready() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"original content";
        let before_hash = compute_git_sha256_from_bytes(content);
        let after_hash = "bbbbbbbb".to_string();

        tokio::fs::write(dir.path().join("index.js"), content)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash: before_hash.clone(),
            after_hash,
            mode: None,
        };

        let result = verify_file_patch(dir.path(), "index.js", &file_info).await;
        assert_eq!(result.status, VerifyStatus::Ready);
        assert_eq!(result.current_hash.unwrap(), before_hash);
    }

    #[tokio::test]
    async fn test_verify_file_patch_already_patched() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"patched content";
        let after_hash = compute_git_sha256_from_bytes(content);

        tokio::fs::write(dir.path().join("index.js"), content)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash: "aaaa".to_string(),
            after_hash: after_hash.clone(),
            mode: None,
        };

        let result = verify_file_patch(dir.path(), "index.js", &file_info).await;
        assert_eq!(result.status, VerifyStatus::AlreadyPatched);
    }

    #[tokio::test]
    async fn test_verify_file_patch_hash_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("index.js"), b"something else")
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash: "aaaa".to_string(),
            after_hash: "bbbb".to_string(),
            mode: None,
        };

        let result = verify_file_patch(dir.path(), "index.js", &file_info).await;
        assert_eq!(result.status, VerifyStatus::HashMismatch);
    }

    #[tokio::test]
    async fn test_verify_with_package_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"original content";
        let before_hash = compute_git_sha256_from_bytes(content);

        // File is at lib/server.js but patch refers to package/lib/server.js
        tokio::fs::create_dir_all(dir.path().join("lib"))
            .await
            .unwrap();
        tokio::fs::write(dir.path().join("lib/server.js"), content)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash: before_hash.clone(),
            after_hash: "bbbb".to_string(),
            mode: None,
        };

        let result = verify_file_patch(dir.path(), "package/lib/server.js", &file_info).await;
        assert_eq!(result.status, VerifyStatus::Ready);
    }

    #[tokio::test]
    async fn test_apply_file_patch_success() {
        let dir = tempfile::tempdir().unwrap();
        let original = b"original";
        let patched = b"patched content";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(dir.path().join("index.js"), original)
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "index.js", patched, &patched_hash)
            .await
            .unwrap();

        let written = tokio::fs::read(dir.path().join("index.js")).await.unwrap();
        assert_eq!(written, patched);
    }

    #[tokio::test]
    async fn test_apply_file_patch_hash_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("index.js"), b"original")
            .await
            .unwrap();

        let result =
            apply_file_patch_at(dir.path(), "index.js", b"patched content", "wrong_hash").await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("Hash verification failed"));
    }

    /// Atomic-write contract: if the apply errors mid-flight (here:
    /// in-memory hash mismatch, which fires BEFORE any disk write),
    /// the target file is byte-identical to its pre-call state AND
    /// no `.socket-stage-*` file is left in the parent directory.
    #[tokio::test]
    async fn test_apply_file_patch_hash_mismatch_leaves_original_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        tokio::fs::write(&path, b"original").await.unwrap();

        let result = apply_file_patch_at(dir.path(), "index.js", b"patched", "deadbeef").await;
        assert!(result.is_err());

        // Original content untouched.
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"original");

        // No stage litter (stage files are named `.socket-stage-*`).
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.starts_with(".socket-stage-"),
                "stage file leaked into parent dir: {name}"
            );
        }
    }

    /// Apply against a hardlink (the pnpm content-store case) must
    /// only mutate this project's view. The sibling link — which
    /// represents another project's `node_modules/<pkg>` or the
    /// global store entry — must keep the original bytes.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_does_not_propagate_to_hardlinked_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project-b").join("foo.js");
        let store = dir.path().join("store-a.js");
        tokio::fs::create_dir_all(project.parent().unwrap())
            .await
            .unwrap();

        // Pre-existing store entry; both project and store point at
        // the same inode (this is what pnpm produces with
        // `package-import-method=hardlink`).
        tokio::fs::write(&store, b"original").await.unwrap();
        tokio::fs::hard_link(&store, &project).await.unwrap();

        let patched = b"patched";
        let patched_hash = compute_git_sha256_from_bytes(patched);
        apply_file_patch_at(project.parent().unwrap(), "foo.js", patched, &patched_hash)
            .await
            .unwrap();

        // Project sees the patched bytes.
        assert_eq!(tokio::fs::read(&project).await.unwrap(), b"patched");
        // Store entry is untouched — the headline pnpm invariant.
        assert_eq!(tokio::fs::read(&store).await.unwrap(), b"original");
    }

    /// Existing read-only file: the patched bytes replace it via stage +
    /// rename and its 0o444 mode is restored bit-for-bit. Mirrors the Go
    /// module cache scenario.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_preserves_readonly_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        let original = b"original";
        let patched = b"patched content";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(&path, original).await.unwrap();
        // 0o444 = r--r--r--. Owner has no write bit.
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "index.js", patched, &patched_hash)
            .await
            .unwrap();

        // Content updated.
        let written = tokio::fs::read(&path).await.unwrap();
        assert_eq!(written, patched);
        // Mode preserved bit-for-bit.
        let mode_after = tokio::fs::metadata(&path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            mode_after, 0o444,
            "mode must be restored to the pre-patch value after the write"
        );
    }

    /// Non-default mode (e.g. 0o755 for an executable script) survives
    /// the patch round-trip unchanged.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_preserves_executable_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bin.sh");
        let original = b"#!/bin/sh\necho old\n";
        let patched = b"#!/bin/sh\necho new\n";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(&path, original).await.unwrap();
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "bin.sh", patched, &patched_hash)
            .await
            .unwrap();

        let mode_after = tokio::fs::metadata(&path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode_after, 0o755);
    }

    /// New file created by the patch: default mode is read-only (0o444)
    /// and the parent directory's uid/gid get inherited (the uid/gid
    /// check is a smoke test — running as a regular user the new file
    /// would already inherit the user's uid, but the test still locks
    /// in that the new file's uid matches the parent's, which is what
    /// the chown call enforces).
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_new_file_is_readonly_and_inherits_dir_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let nested = "new-dir/new.js";
        let patched = b"brand new file content\n";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        // File does not yet exist — this is the new-file path.
        apply_file_patch_at(dir.path(), nested, patched, &patched_hash)
            .await
            .unwrap();

        let path = dir.path().join(nested);
        // Default new-file mode is 0o444.
        let mode = tokio::fs::metadata(&path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o444, "new files default to read-only");

        // uid/gid inherited from the parent directory.
        let parent_meta = tokio::fs::metadata(path.parent().unwrap()).await.unwrap();
        let file_meta = tokio::fs::metadata(&path).await.unwrap();
        assert_eq!(file_meta.uid(), parent_meta.uid());
        assert_eq!(file_meta.gid(), parent_meta.gid());
    }

    /// Existing patched file's uid/gid survive the round-trip. We can
    /// only verify "uid stays the same" without root, but that's
    /// enough to catch a regression that accidentally clobbered ownership.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_preserves_uid_gid() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        let original = b"orig";
        let patched = b"new";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(&path, original).await.unwrap();
        let pre = tokio::fs::metadata(&path).await.unwrap();

        apply_file_patch_at(dir.path(), "index.js", patched, &patched_hash)
            .await
            .unwrap();

        let post = tokio::fs::metadata(&path).await.unwrap();
        assert_eq!(pre.uid(), post.uid());
        assert_eq!(pre.gid(), post.gid());
    }

    /// Read-only package directory (Go's module cache marks both files
    /// 0o444 AND directories 0o555). The stage+rename write path needs
    /// owner-write on the directory; `apply_file_patch_at` must grant it for
    /// the write and then restore the directory to its exact prior mode.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_in_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        let original = b"original";
        let patched = b"patched content";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(&path, original).await.unwrap();
        // Read-only file inside a read-only directory.
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
            .await
            .unwrap();
        tokio::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "index.js", patched, &patched_hash)
            .await
            .expect("apply must succeed even inside a read-only directory");

        // Content updated.
        assert_eq!(tokio::fs::read(&path).await.unwrap(), patched);
        // File mode restored.
        assert_eq!(
            tokio::fs::metadata(&path)
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o444
        );
        // Directory mode restored to exactly what it was (0o555).
        assert_eq!(
            tokio::fs::metadata(dir.path())
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o555,
            "directory mode must be restored after the write"
        );
        // No stage litter survived in the directory.
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(!name.starts_with(".socket-stage-"), "stage leaked: {name}");
        }

        // Re-grant write so the TempDir can clean itself up.
        tokio::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
    }

    /// A brand-new file created by a patch inside a read-only directory:
    /// the directory must be temporarily writable for the create, then
    /// restored, and the new file gets the default 0o444 mode.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_new_file_in_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let patched = b"brand new\n";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "new.js", patched, &patched_hash)
            .await
            .expect("new-file apply must succeed inside a read-only directory");

        let path = dir.path().join("new.js");
        assert_eq!(tokio::fs::read(&path).await.unwrap(), patched);
        assert_eq!(
            tokio::fs::metadata(&path)
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o444
        );
        // Directory mode restored.
        assert_eq!(
            tokio::fs::metadata(dir.path())
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o555
        );

        tokio::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
    }

    /// setuid/setgid bits survive the patch round-trip. `chown(2)` strips
    /// these bits even when the uid/gid are unchanged, so the restore
    /// must chown BEFORE it chmods.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_preserves_setuid_bit() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("suid-bin");
        let patched = b"new payload";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(&path, b"old payload").await.unwrap();
        // setuid + rwxr-xr-x.
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4755))
            .await
            .unwrap();
        // Guard: skip if the filesystem refused the setuid bit (some
        // mount options strip it) so the test stays meaningful where it
        // can run and never gives a false failure where it can't.
        let pre = tokio::fs::metadata(&path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        if pre != 0o4755 {
            return;
        }

        apply_file_patch_at(dir.path(), "suid-bin", patched, &patched_hash)
            .await
            .unwrap();

        let mode_after = tokio::fs::metadata(&path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            mode_after, 0o4755,
            "setuid bit must survive the patch (chown must run before chmod)"
        );
    }

    /// End-to-end blob apply against a fully read-only package directory.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_package_patch_in_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;

        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(pkg_dir.path().join("index.js"), original)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&after_hash), patched)
            .await
            .unwrap();
        // Lock both the file and the directory down (Go cache layout).
        tokio::fs::set_permissions(
            pkg_dir.path().join("index.js"),
            std::fs::Permissions::from_mode(0o444),
        )
        .await
        .unwrap();
        tokio::fs::set_permissions(pkg_dir.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: after_hash.clone(),
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:golang/example.com/x@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(result.success, "expected success: {:?}", result.error);
        assert_eq!(result.files_patched.len(), 1);
        let written = tokio::fs::read(pkg_dir.path().join("index.js"))
            .await
            .unwrap();
        assert_eq!(written, patched);

        tokio::fs::set_permissions(pkg_dir.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
    }

    /// A package directory that is a `.git` directory, or a key naming
    /// one, is never written, whatever the mismatch policy.
    #[tokio::test]
    async fn git_directory_is_never_patched_under_any_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let git = tmp.path().join("proj/.git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        std::fs::write(git.join("config"), b"[core]\n").unwrap();
        let pkg = tmp.path().join("proj/vendor/acme/pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        let blobs = tmp.path().join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        let payload = b"planted\n";
        let after_hash = compute_git_sha256_from_bytes(payload);
        std::fs::write(blobs.join(&after_hash), payload).unwrap();
        let new_file = |key: &str| {
            HashMap::from([(
                key.to_string(),
                PatchFileInfo {
                    before_hash: String::new(),
                    after_hash: after_hash.clone(),
                    mode: None,
                },
            )])
        };

        for policy in [
            MismatchPolicy::Warn,
            MismatchPolicy::Force,
            MismatchPolicy::SocketContent,
        ] {
            for (dir, key) in [
                (&git, "config"),
                (&git, "hooks/pre-commit"),
                (&pkg, ".git/config"),
            ] {
                let result = apply_package_patch(
                    crate::utils::repo_root::ReadScope::Workspace,
                    "pkg:composer/acme/pkg@1.0.0",
                    dir,
                    &new_file(key),
                    &PatchSources::blobs_only(&blobs),
                    false,
                    policy,
                )
                .await;
                assert!(!result.success, "{policy:?} {key}");
            }
        }
        assert_eq!(std::fs::read(git.join("config")).unwrap(), b"[core]\n");
        assert!(!git.join("hooks/pre-commit").exists());
        assert!(!pkg.join(".git").exists());
    }

    /// The write itself refuses an entry whose directory is a link out of
    /// the package, and a `.git` key, before anything is staged.
    #[cfg(unix)]
    #[test]
    fn package_write_refuses_an_entry_outside_the_package() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = tmp.path().join("pkg");
        std::fs::create_dir_all(pkg.join("lib")).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, pkg.join("out")).unwrap();
        let content = b"x";
        let hash = compute_git_sha256_from_bytes(content);

        let mut write = PackageWrite::new();
        for key in ["out/x.rb", "out/new/x.rb", ".git/config", "lib/.Git/x"] {
            assert!(
                write.stage_write(&pkg, key, content, &hash, None).is_err(),
                "{key}"
            );
            assert!(write.stage_delete(&pkg, key).is_err(), "{key}");
        }
        write
            .stage_write(&pkg, "lib/x.rb", content, &hash, None)
            .unwrap();
        write.commit().unwrap();
        drop(write);
        assert_eq!(std::fs::read(pkg.join("lib/x.rb")).unwrap(), content);
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn test_apply_package_patch_success() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        // Write original file
        tokio::fs::write(pkg_dir.path().join("index.js"), original)
            .await
            .unwrap();

        // Write blob
        tokio::fs::write(blobs_dir.path().join(&after_hash), patched)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: after_hash.clone(),
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(result.success);
        assert_eq!(result.files_patched.len(), 1);
        assert!(result.error.is_none());
    }

    /// A vendored crate with `lib.rs` (original bytes) and a
    /// `.cargo-checksum.json` holding `checksum`; returns the package dir,
    /// the blobs dir and the patch's files.
    async fn cargo_fixture(
        checksum: &str,
    ) -> (
        tempfile::TempDir,
        tempfile::TempDir,
        HashMap<String, PatchFileInfo>,
    ) {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let (original, patched) = (b"original content", b"patched content");
        let after_hash = compute_git_sha256_from_bytes(patched);
        tokio::fs::write(pkg_dir.path().join("lib.rs"), original)
            .await
            .unwrap();
        tokio::fs::write(pkg_dir.path().join(".cargo-checksum.json"), checksum)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&after_hash), patched)
            .await
            .unwrap();
        let files = HashMap::from([(
            "lib.rs".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(original),
                after_hash,
                mode: None,
            },
        )]);
        (pkg_dir, blobs_dir, files)
    }

    async fn apply_cargo(
        pkg: &Path,
        blobs: &Path,
        files: &HashMap<String, PatchFileInfo>,
    ) -> ApplyResult {
        apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:cargo/demo@1.0.0",
            pkg,
            files,
            &PatchSources::blobs_only(blobs),
            false,
            MismatchPolicy::Warn,
        )
        .await
    }

    /// The `files` entry `.cargo-checksum.json` lists for `lib.rs`.
    fn listed_checksum(pkg: &Path) -> String {
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(pkg.join(".cargo-checksum.json")).unwrap())
                .unwrap();
        json["files"]["lib.rs"].as_str().unwrap().to_string()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        crate::utils::digest::sha256_hex_of(bytes)
    }

    /// A sidecar that cannot be brought in line fails the package and the
    /// file just written is put back: patched sources under a checksum
    /// file that does not describe them are a crate cargo refuses to
    /// build, and the run used to report it applied.
    #[tokio::test]
    async fn test_apply_sidecar_failure_fails_the_package_and_puts_files_back() {
        let (pkg_dir, blobs_dir, files) = cargo_fixture("not json").await;
        let pkg = pkg_dir.path();

        let result = apply_cargo(pkg, blobs_dir.path(), &files).await;

        assert!(!result.success, "a failed sidecar fixup fails the package");
        assert!(result.files_patched.is_empty());
        let error = result.error.unwrap();
        assert!(
            error.contains("sidecar fixup failed") && error.contains(".cargo-checksum.json"),
            "{error}"
        );
        assert_eq!(
            std::fs::read(pkg.join("lib.rs")).unwrap(),
            b"original content"
        );
        assert_eq!(names_in(pkg), [".cargo-checksum.json", "lib.rs"]);
        assert!(result.sidecar.is_some_and(|s| s.fixup_failure().is_some()));
    }

    /// A package whose files are all already patched still has its
    /// sidecar brought in line (a run that died after its last rename
    /// never ran the fixup), reports the repair, and reports nothing once
    /// the sidecar agrees; a sidecar that cannot be fixed fails it.
    #[tokio::test]
    async fn test_apply_rechecks_the_sidecar_of_an_already_patched_package() {
        let stale = format!(
            r#"{{"files":{{"lib.rs":"{}"}},"package":"x"}}"#,
            sha256_hex(b"original content")
        );
        let (pkg_dir, blobs_dir, files) = cargo_fixture(&stale).await;
        let pkg = pkg_dir.path();
        // What the interrupted run left: the patched file, the old checksum.
        std::fs::write(pkg.join("lib.rs"), b"patched content").unwrap();

        let result = apply_cargo(pkg, blobs_dir.path(), &files).await;
        assert!(result.success, "{:?}", result.error);
        assert!(result.files_patched.is_empty());
        assert_eq!(listed_checksum(pkg), sha256_hex(b"patched content"));
        let record = result.sidecar.expect("the repair is reported");
        assert_eq!(record.files[0].path, ".cargo-checksum.json");
        assert!(record.advisory.is_none());

        let again = apply_cargo(pkg, blobs_dir.path(), &files).await;
        assert!(again.success);
        assert!(again.sidecar.is_none(), "nothing left to repair");

        std::fs::write(pkg.join(".cargo-checksum.json"), b"not json").unwrap();
        let broken = apply_cargo(pkg, blobs_dir.path(), &files).await;
        assert!(!broken.success, "an unfixable sidecar fails the package");
        assert!(broken
            .error
            .is_some_and(|e| e.contains("sidecar fixup failed")));
        assert_eq!(
            std::fs::read(pkg.join("lib.rs")).unwrap(),
            b"patched content"
        );
    }

    #[tokio::test]
    async fn test_apply_package_patch_dry_run() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let before_hash = compute_git_sha256_from_bytes(original);

        tokio::fs::write(pkg_dir.path().join("index.js"), original)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: "bbbb".to_string(),
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            true,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(result.success);
        assert_eq!(result.files_patched.len(), 0); // dry run: nothing actually patched

        // File should still have original content
        let content = tokio::fs::read(pkg_dir.path().join("index.js"))
            .await
            .unwrap();
        assert_eq!(content, original);
    }

    /// A cached blob whose bytes changed (here the CRLF form a
    /// `core.autocrlf` checkout leaves) fails the package without writing,
    /// and the error names the cache entry and the command that replaces
    /// it: re-running `apply` can never fix it.
    #[tokio::test]
    async fn test_apply_package_patch_corrupt_blob_names_the_blob_and_repair() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original\ncontent\n";
        let patched = b"patched\ncontent\n";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(pkg_dir.path().join("index.js"), original)
            .await
            .unwrap();
        tokio::fs::write(
            blobs_dir.path().join(&after_hash),
            b"patched\r\ncontent\r\n",
        )
        .await
        .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash: after_hash.clone(),
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(!result.success);
        let err = result.error.expect("a corrupt blob is an error");
        assert!(
            err.contains(&blobs_dir.path().join(&after_hash).display().to_string()),
            "the error names the blob file: {err}"
        );
        assert!(
            err.contains("is corrupt") && err.contains("`socket-patch repair`"),
            "the error says what is wrong and what fixes it: {err}"
        );
        assert_eq!(
            tokio::fs::read(pkg_dir.path().join("index.js"))
                .await
                .unwrap(),
            original,
            "nothing was written"
        );
    }

    #[tokio::test]
    async fn test_apply_package_patch_all_already_patched() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let patched = b"patched content";
        let after_hash = compute_git_sha256_from_bytes(patched);

        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash,
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(result.success);
        assert_eq!(result.files_patched.len(), 0);
    }

    #[tokio::test]
    async fn test_apply_package_patch_hash_mismatch_blocks() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        tokio::fs::write(pkg_dir.path().join("index.js"), b"something unexpected")
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: "bbbb".to_string(),
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(!result.success);
        assert!(result.error.is_some());
    }

    /// The CLI default (`SocketContent`) overwrites content an earlier
    /// Socket patch wrote (its hash names a stored blob), as on a patch
    /// update, and refuses any other mismatch like `Strict`.
    #[tokio::test]
    async fn socket_content_policy_overwrites_only_earlier_socket_output() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let patched = b"new socket patch";
        let after_hash = compute_git_sha256_from_bytes(patched);
        let previous = b"old socket patch";
        tokio::fs::write(blobs_dir.path().join(&after_hash), patched)
            .await
            .unwrap();
        tokio::fs::write(
            blobs_dir
                .path()
                .join(compute_git_sha256_from_bytes(previous)),
            previous,
        )
        .await
        .unwrap();
        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash,
                mode: None,
            },
        );
        let target = pkg_dir.path().join("index.js");
        let sources = PatchSources::blobs_only(blobs_dir.path());
        let run = || {
            apply_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/test@1.0.0",
                pkg_dir.path(),
                &files,
                &sources,
                false,
                MismatchPolicy::SocketContent,
            )
        };

        tokio::fs::write(&target, previous).await.unwrap();
        let result = run().await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(tokio::fs::read(&target).await.unwrap(), patched);
        let v = &result.files_verified[0];
        assert!(
            v.expected_hash.is_some() && v.current_hash != v.expected_hash,
            "the overwrite keeps its warning signature"
        );

        let local = b"a local edit";
        tokio::fs::write(&target, local).await.unwrap();
        let result = run().await;
        assert!(!result.success);
        assert_eq!(tokio::fs::read(&target).await.unwrap(), local);
    }

    /// The legacy folder beside `blobs_path` holds Socket content too: a
    /// file an earlier patch wrote is overwritten when that folder holds
    /// its bytes, and only then. An entry whose bytes are not the ones its
    /// name says vouches for nothing.
    #[tokio::test]
    async fn socket_content_policy_knows_the_legacy_folder_beside_blobs() {
        use crate::api::blob_fetcher::LEGACY_BLOBS_DIR;

        let pkg_dir = tempfile::tempdir().unwrap();
        let socket_dir = tempfile::tempdir().unwrap();
        let blobs_dir = socket_dir.path().join("blobs");
        let legacy_dir = socket_dir.path().join(LEGACY_BLOBS_DIR);
        tokio::fs::create_dir(&blobs_dir).await.unwrap();
        tokio::fs::create_dir(&legacy_dir).await.unwrap();
        let patched = b"new socket patch";
        let after_hash = compute_git_sha256_from_bytes(patched);
        tokio::fs::write(blobs_dir.join(&after_hash), patched)
            .await
            .unwrap();
        let previous = b"old socket patch";
        tokio::fs::write(
            legacy_dir.join(compute_git_sha256_from_bytes(previous)),
            previous,
        )
        .await
        .unwrap();
        let torn = b"a local edit";
        tokio::fs::write(
            legacy_dir.join(compute_git_sha256_from_bytes(torn)),
            b"not the bytes the name says",
        )
        .await
        .unwrap();
        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash,
                mode: None,
            },
        );
        let target = pkg_dir.path().join("index.js");
        let sources = PatchSources::blobs_only(&blobs_dir);
        let run = || {
            apply_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/test@1.0.0",
                pkg_dir.path(),
                &files,
                &sources,
                false,
                MismatchPolicy::SocketContent,
            )
        };

        tokio::fs::write(&target, previous).await.unwrap();
        let result = run().await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(tokio::fs::read(&target).await.unwrap(), patched);
        let v = &result.files_verified[0];
        assert!(
            v.expected_hash.is_some() && v.current_hash != v.expected_hash,
            "the overwrite keeps its warning signature"
        );

        tokio::fs::write(&target, torn).await.unwrap();
        let result = run().await;
        assert!(!result.success);
        assert_eq!(tokio::fs::read(&target).await.unwrap(), torn);

        // Only beside a directory named `blobs`: the same entry beside a
        // blob directory of another name is not asked.
        let bare = socket_dir.path().join("staged");
        tokio::fs::rename(&blobs_dir, &bare).await.unwrap();
        let sources = PatchSources::blobs_only(&bare);
        tokio::fs::write(&target, previous).await.unwrap();
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &sources,
            false,
            MismatchPolicy::SocketContent,
        )
        .await;
        assert!(!result.success);
        assert_eq!(tokio::fs::read(&target).await.unwrap(), previous);
    }

    /// beforeHash mismatch across the three policies: the DEFAULT (Warn)
    /// overwrites with the verified patched content and keeps the
    /// promoted warning signature (`Ready` + `expected_hash: Some` +
    /// differing `current_hash`); `Strict` is a hard error; `Force`
    /// behaves like Warn (its extra tolerance is missing files).
    #[tokio::test]
    async fn test_apply_package_patch_hash_mismatch_policies() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let patched = b"patched content";
        let after_hash = compute_git_sha256_from_bytes(patched);
        let divergent = b"something unexpected";

        tokio::fs::write(blobs_dir.path().join(&after_hash), patched)
            .await
            .unwrap();
        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: after_hash.clone(),
                mode: None,
            },
        );

        for policy in [MismatchPolicy::Warn, MismatchPolicy::Force] {
            tokio::fs::write(pkg_dir.path().join("index.js"), divergent)
                .await
                .unwrap();
            let result = apply_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/test@1.0.0",
                pkg_dir.path(),
                &files,
                &PatchSources::blobs_only(blobs_dir.path()),
                false,
                policy,
            )
            .await;
            assert!(result.success, "{policy:?}: {:?}", result.error);
            assert_eq!(result.files_patched.len(), 1, "{policy:?}");
            // The promoted verify keeps the mismatch signature for the
            // caller's warning report.
            let v = &result.files_verified[0];
            assert_eq!(v.status, VerifyStatus::Ready, "{policy:?}");
            assert!(
                v.expected_hash.is_some() && v.current_hash != v.expected_hash,
                "{policy:?}: promoted signature retained"
            );
            // The bytes on disk are EXACTLY the verified patched content.
            let written = tokio::fs::read(pkg_dir.path().join("index.js"))
                .await
                .unwrap();
            assert_eq!(written, patched, "{policy:?}");
        }

        // Strict: fail-closed, file untouched.
        tokio::fs::write(pkg_dir.path().join("index.js"), divergent)
            .await
            .unwrap();
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Strict,
        )
        .await;
        assert!(!result.success);
        assert!(result
            .error
            .as_deref()
            .unwrap_or("")
            .contains("does not match"));
        let untouched = tokio::fs::read(pkg_dir.path().join("index.js"))
            .await
            .unwrap();
        assert_eq!(untouched, divergent, "strict never writes");

        // A missing pre-existing file is STILL an error by default and
        // under strict — only Force skips it.
        tokio::fs::remove_file(pkg_dir.path().join("index.js"))
            .await
            .unwrap();
        for policy in [MismatchPolicy::Warn, MismatchPolicy::Strict] {
            let result = apply_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/test@1.0.0",
                pkg_dir.path(),
                &files,
                &PatchSources::blobs_only(blobs_dir.path()),
                false,
                policy,
            )
            .await;
            assert!(!result.success, "{policy:?}: missing file fails closed");
        }
    }

    #[tokio::test]
    async fn test_apply_package_patch_force_not_found_skips() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let mut files = HashMap::new();
        files.insert(
            "missing.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: "bbbb".to_string(),
                mode: None,
            },
        );

        // Without force: should fail (NotFound for non-new file)
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;
        assert!(!result.success);

        // With force: should succeed by skipping the missing file
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Force,
        )
        .await;
        assert!(result.success);
        assert_eq!(result.files_patched.len(), 0);
        let note = result.error.expect("the skipped file is named");
        assert!(
            note.contains("missing.js") && note.contains(FILES_SKIPPED_MARKER),
            "{note}"
        );
    }

    /// `--force` over a package with one target file missing: the run that
    /// writes the others names the file it skipped, and so does the next
    /// run, which writes nothing and reads as already patched rather than
    /// as an apply of no file.
    #[tokio::test]
    async fn test_force_names_the_files_it_skips() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let pkg = pkg_dir.path();
        let mut files = HashMap::new();
        for name in ["a.js", "b.js", "c.js"] {
            let (original, patched) = (format!("original {name}"), format!("patched {name}"));
            let after_hash = compute_git_sha256_from_bytes(patched.as_bytes());
            if name != "b.js" {
                std::fs::write(pkg.join(name), &original).unwrap();
            }
            std::fs::write(blobs_dir.path().join(&after_hash), &patched).unwrap();
            files.insert(
                name.to_string(),
                PatchFileInfo {
                    before_hash: compute_git_sha256_from_bytes(original.as_bytes()),
                    after_hash,
                    mode: None,
                },
            );
        }
        let sources = PatchSources::blobs_only(blobs_dir.path());
        let apply = || {
            apply_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/test@1.0.0",
                pkg,
                &files,
                &sources,
                false,
                MismatchPolicy::Force,
            )
        };
        let expected = format!("1 patch file {FILES_SKIPPED_MARKER}: b.js");

        let first = apply().await;
        assert!(first.success);
        assert_eq!(first.files_patched, ["a.js", "c.js"]);
        assert_eq!(first.error.as_deref(), Some(expected.as_str()));
        assert_eq!(
            advisory_warning_codes(&expected),
            ["patch_files_skipped"],
            "the CLI reports the note as a warning"
        );

        let second = apply().await;
        assert!(second.success);
        assert!(second.files_patched.is_empty());
        assert_eq!(second.error.as_deref(), Some(expected.as_str()));
        assert!(
            second
                .files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "a run that wrote nothing must not read as an apply: {:?}",
            second.files_verified
        );
        assert_eq!(second.files_verified.len(), 2);
    }

    /// With several missing files the error always names the first one
    /// in file-name order, not whichever the `HashMap` yields first.
    #[tokio::test]
    async fn test_apply_missing_files_error_names_the_first_in_order() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let mut files = HashMap::new();
        for name in ["lodash.min.js", "lodash.js", "package/z.js", "fp.js"] {
            files.insert(
                name.to_string(),
                PatchFileInfo {
                    before_hash: "a".repeat(64),
                    after_hash: "b".repeat(64),
                    mode: None,
                },
            );
        }
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/lodash@4.17.20",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            true,
            MismatchPolicy::Warn,
        )
        .await;
        assert_eq!(
            result.error.as_deref(),
            Some("Cannot apply patch: fp.js - File not found")
        );
        let order: Vec<_> = files_in_order(&files)
            .into_iter()
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(
            order,
            ["fp.js", "lodash.js", "lodash.min.js", "package/z.js"]
        );
    }

    /// A blob-only fixture: the original file on disk and its patched
    /// content staged as a per-file blob. Only the macOS `chflags` test
    /// below still uses it.
    #[cfg(target_os = "macos")]
    async fn make_fixture() -> (
        tempfile::TempDir,  // root holding pkg/ and blobs/
        std::path::PathBuf, // pkg dir
        std::path::PathBuf, // blobs dir
        HashMap<String, PatchFileInfo>,
        Vec<u8>, // original bytes
    ) {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();

        let original: Vec<u8> = b"the original content of the file".to_vec();
        let patched: Vec<u8> = b"the PATCHED content of the file!".to_vec();
        let before_hash = compute_git_sha256_from_bytes(&original);
        let after_hash = compute_git_sha256_from_bytes(&patched);
        tokio::fs::write(pkg_dir.join("index.js"), &original)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.join(&after_hash), &patched)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash,
                mode: None,
            },
        );
        (root, pkg_dir, blobs_dir, files, original)
    }

    /// New file in a NEW subdirectory inside a read-only package
    /// directory. Go's module cache marks directories 0o555; a patch that
    /// adds a file under a not-yet-existing subdir must still apply, and
    /// the directory's mode must be restored afterward.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_new_file_in_new_subdir_of_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let patched = b"brand new nested\n";
        let patched_hash = compute_git_sha256_from_bytes(patched);
        // Deeply nested: forces create_dir_all to build several levels
        // starting from the read-only package root.
        tokio::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "a/b/c/new.js", patched, &patched_hash)
            .await
            .expect("apply must succeed creating a subdir chain in a read-only pkg dir");

        let path = dir.path().join("a/b/c/new.js");
        assert_eq!(tokio::fs::read(&path).await.unwrap(), patched);
        // New file still defaults to read-only.
        assert_eq!(
            tokio::fs::metadata(&path)
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o444
        );
        // The pre-existing read-only package root is restored exactly.
        assert_eq!(
            tokio::fs::metadata(dir.path())
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o555,
            "package root mode must be restored after the mkdir"
        );
        // No stage litter at the root.
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(!name.starts_with(".socket-stage-"), "stage leaked: {name}");
        }

        // Re-grant write so the TempDir can clean itself up.
        tokio::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
    }

    /// New file under an EXISTING read-only subdirectory (not the root).
    /// The immediate parent already exists and is 0o555; the dedicated
    /// `DirWriteGuard` must relax it for the stage+rename and restore it.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_new_file_in_existing_readonly_subdir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        tokio::fs::create_dir_all(&sub).await.unwrap();
        let patched = b"nested\n";
        let patched_hash = compute_git_sha256_from_bytes(patched);

        // Lock the subdir (and root) read-only.
        tokio::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        tokio::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        apply_file_patch_at(dir.path(), "sub/new.js", patched, &patched_hash)
            .await
            .expect("apply must succeed in an existing read-only subdir");

        assert_eq!(tokio::fs::read(sub.join("new.js")).await.unwrap(), patched);
        assert_eq!(
            tokio::fs::metadata(&sub)
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o555,
            "existing subdir mode must be restored"
        );

        tokio::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
        tokio::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
    }

    /// Variant selection must be driven by an on-disk `beforeHash` match
    /// against a file that can actually discriminate between
    /// distributions. A NEW file (empty `beforeHash`) verifies Ready
    /// against ANY environment, so it must never be the basis for
    /// selecting a variant, whatever the `HashMap` iteration order. The
    /// loop re-builds the maps each round so the randomized iteration
    /// order is exercised.
    #[tokio::test]
    async fn test_select_installed_variants_new_file_never_drives_selection() {
        let dir = tempfile::tempdir().unwrap();
        let installed = b"installed wheel bytes";
        tokio::fs::write(dir.path().join("mod.py"), installed)
            .await
            .unwrap();
        let installed_hash = compute_git_sha256_from_bytes(installed);
        let other_hash = compute_git_sha256_from_bytes(b"other wheel bytes");

        for round in 0..64 {
            // Variant A: matches the installed distribution.
            let mut variant_a = HashMap::new();
            variant_a.insert(
                "mod.py".to_string(),
                PatchFileInfo {
                    before_hash: installed_hash.clone(),
                    after_hash: "a".repeat(64),
                    mode: None,
                },
            );
            variant_a.insert(
                "zz_new_shim.py".to_string(),
                PatchFileInfo {
                    before_hash: String::new(), // new file
                    after_hash: "b".repeat(64),
                    mode: None,
                },
            );
            // Variant B: a different distribution (mod.py bytes differ),
            // but it adds the same new file.
            let mut variant_b = HashMap::new();
            variant_b.insert(
                "mod.py".to_string(),
                PatchFileInfo {
                    before_hash: other_hash.clone(),
                    after_hash: "c".repeat(64),
                    mode: None,
                },
            );
            variant_b.insert(
                "zz_new_shim.py".to_string(),
                PatchFileInfo {
                    before_hash: String::new(), // new file
                    after_hash: "d".repeat(64),
                    mode: None,
                },
            );

            let variants: Vec<(&str, &HashMap<String, PatchFileInfo>)> = vec![
                ("pkg:pypi/x@1.0.0?artifact_id=installed", &variant_a),
                ("pkg:pypi/x@1.0.0?artifact_id=other", &variant_b),
            ];
            let matched = select_installed_variants(dir.path(), &variants).await;
            assert_eq!(
                matched,
                vec![0],
                "round {round}: only the installed variant may match — a new \
                 file (empty beforeHash) must never drive selection"
            );
        }
    }

    /// A variant whose files are ALL new (no `beforeHash` anywhere) has
    /// nothing that can disqualify it against the installed bytes — it
    /// must keep matching, consistent with the documented no-files
    /// behavior.
    #[tokio::test]
    async fn test_select_installed_variants_all_new_files_variant_matches() {
        let dir = tempfile::tempdir().unwrap();
        let mut variant = HashMap::new();
        variant.insert(
            "shim.py".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: "a".repeat(64),
                mode: None,
            },
        );
        let variants: Vec<(&str, &HashMap<String, PatchFileInfo>)> =
            vec![("pkg:pypi/x@1.0.0?artifact_id=only", &variant)];
        let matched = select_installed_variants(dir.path(), &variants).await;
        assert_eq!(matched, vec![0]);
    }

    /// A Gradle `files-2.1` version dir: each classifier jar sits in its
    /// own hash dir, and the variant whose jar is there matches through
    /// `installed_copies`; `_any` matches across copies (one classifier in
    /// `~/.m2`, the other in the Gradle cache).
    #[tokio::test]
    async fn test_select_installed_variants_expands_gradle_hash_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let version = tmp
            .path()
            .join(".gradle/caches/modules-2/files-2.1/org.example/native-lib/1.0.0");
        let linux = b"linux jar".as_slice();
        let osx = b"osx jar".as_slice();
        let linux_dir = version.join("1".repeat(40));
        tokio::fs::create_dir_all(&linux_dir).await.unwrap();
        tokio::fs::write(linux_dir.join("native-lib-1.0.0-linux.jar"), linux)
            .await
            .unwrap();
        let variant = |leaf: &str, before: &[u8]| {
            HashMap::from([(
                format!("package/{leaf}"),
                PatchFileInfo {
                    before_hash: compute_git_sha256_from_bytes(before),
                    after_hash: "a".repeat(64),
                    mode: None,
                },
            )])
        };
        let linux_v = variant("native-lib-1.0.0-linux.jar", linux);
        let osx_v = variant("native-lib-1.0.0-osx.jar", osx);
        let variants: Vec<(&str, &HashMap<String, PatchFileInfo>)> = vec![
            (
                "pkg:maven/org.example/native-lib@1.0.0?classifier=linux",
                &linux_v,
            ),
            (
                "pkg:maven/org.example/native-lib@1.0.0?classifier=osx",
                &osx_v,
            ),
        ];
        assert_eq!(
            select_installed_variants(&version, &variants).await,
            vec![0]
        );

        let m2 = tmp.path().join("m2/org/example/native-lib/1.0.0");
        tokio::fs::create_dir_all(&m2).await.unwrap();
        tokio::fs::write(m2.join("native-lib-1.0.0-osx.jar"), osx)
            .await
            .unwrap();
        assert_eq!(
            select_installed_variants_any(&[m2.clone(), version.clone()], &variants).await,
            vec![0, 1]
        );
        assert_eq!(
            select_installed_variants_any(&[m2], &variants).await,
            vec![1]
        );
    }

    #[test]
    fn test_applied_via_as_tag() {
        assert_eq!(AppliedVia::Blob.as_tag(), "blob");
    }

    /// Retried partial apply must not wedge cargo: a previous apply
    /// that failed partway (e.g. a missing blob for the second file) left
    /// the first file PATCHED on disk but returned before the sidecar
    /// boundary, so `.cargo-checksum.json` still carries that file's
    /// ORIGINAL hash. On the retry the file verifies `AlreadyPatched` and
    /// is skipped by the patch loop — but it must still be included in the
    /// sidecar fixup, or its checksum entry stays stale forever and
    /// `cargo build` refuses the crate even though the retry reported
    /// success.
    /// `--force` with an already patched Coursier jar and a missing file:
    /// nothing is written, yet a sidecar resync an earlier apply could not
    /// finish is retried (the jar's `__sha1` still names the old bytes).
    #[tokio::test]
    async fn test_force_skip_retries_a_stale_coursier_sidecar() {
        use sha1::Digest as _;
        let pkg_dir = tempfile::tempdir().unwrap();
        let pkg = pkg_dir.path();
        let jar = "a-1.0.jar";
        tokio::fs::write(pkg.join(jar), b"patched jar")
            .await
            .unwrap();
        let stale = hex::encode(sha1::Sha1::digest(b"original jar"));
        tokio::fs::write(pkg.join(format!(".{jar}__sha1")), &stale)
            .await
            .unwrap();
        let mut files = HashMap::new();
        files.insert(
            jar.to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(b"original jar"),
                after_hash: compute_git_sha256_from_bytes(b"patched jar"),
                mode: None,
            },
        );
        files.insert(
            "a-1.0-extra.jar".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(b"x"),
                after_hash: compute_git_sha256_from_bytes(b"y"),
                mode: None,
            },
        );
        let blobs = tempfile::tempdir().unwrap();
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:maven/g/a@1.0",
            pkg,
            &files,
            &PatchSources::blobs_only(blobs.path()),
            false,
            MismatchPolicy::Force,
        )
        .await;
        assert!(result.success, "{:?}", result.error);
        assert!(result.files_patched.is_empty());
        assert!(result.sidecar.is_some(), "the resync was retried");
        assert_eq!(
            tokio::fs::read_to_string(pkg.join(format!(".{jar}__sha1")))
                .await
                .unwrap(),
            hex::encode(sha1::Sha1::digest(b"patched jar"))
        );
    }

    #[tokio::test]
    async fn test_apply_retry_resyncs_already_patched_checksum_entries() {
        fn plain_sha256(b: &[u8]) -> String {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(b))
        }

        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();
        let pkg = pkg_dir.path();

        // State left by the interrupted run: a.rs already patched, b.rs
        // still original, checksum entries both at ORIGINAL hashes.
        tokio::fs::write(pkg.join("a.rs"), b"patched a")
            .await
            .unwrap();
        tokio::fs::write(pkg.join("b.rs"), b"original b")
            .await
            .unwrap();
        let checksum = serde_json::json!({
            "files": {
                "a.rs": plain_sha256(b"original a"),
                "b.rs": plain_sha256(b"original b"),
            },
            "package": "x",
        });
        tokio::fs::write(
            pkg.join(".cargo-checksum.json"),
            serde_json::to_string_pretty(&checksum).unwrap(),
        )
        .await
        .unwrap();

        // The retry has b's blob available.
        let b_after = compute_git_sha256_from_bytes(b"patched b");
        tokio::fs::write(blobs_dir.path().join(&b_after), b"patched b")
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "a.rs".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(b"original a"),
                after_hash: compute_git_sha256_from_bytes(b"patched a"),
                mode: None,
            },
        );
        files.insert(
            "b.rs".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(b"original b"),
                after_hash: b_after,
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:cargo/mycrate@1.0.0",
            pkg,
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(result.success, "retry must succeed: {:?}", result.error);
        assert_eq!(result.files_patched, vec!["b.rs".to_string()]);

        let post: serde_json::Value = serde_json::from_str(
            &tokio::fs::read_to_string(pkg.join(".cargo-checksum.json"))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            post["files"]["b.rs"].as_str().unwrap(),
            plain_sha256(b"patched b"),
            "the freshly patched file's entry must be rewritten"
        );
        assert_eq!(
            post["files"]["a.rs"].as_str().unwrap(),
            plain_sha256(b"patched a"),
            "an AlreadyPatched file from the interrupted run must be resynced \
             too — a stale original-hash entry wedges cargo build"
        );
    }

    // ── New-file entry over existing divergent content ───────────────
    //
    // A new-file entry (empty beforeHash) whose target path ALREADY holds
    // content matching neither hash — a stale or locally-created file at a
    // path the patch adds. `verify_file_patch` deliberately treats this as
    // Ready (force overwrite; see the comment above the `is_new_file`
    // branch after the AlreadyPatched check).

    #[tokio::test]
    async fn test_verify_file_patch_new_file_over_divergent_existing_content() {
        let dir = tempfile::tempdir().unwrap();
        let stale = b"stale local content";
        let stale_hash = compute_git_sha256_from_bytes(stale);
        let after_hash = compute_git_sha256_from_bytes(b"fresh");

        tokio::fs::write(dir.path().join("new.js"), stale)
            .await
            .unwrap();

        let file_info = PatchFileInfo {
            before_hash: String::new(),
            after_hash: after_hash.clone(),
            mode: None,
        };

        let result = verify_file_patch(dir.path(), "new.js", &file_info).await;
        assert_eq!(result.status, VerifyStatus::Ready);
        assert_eq!(result.current_hash.as_deref(), Some(stale_hash.as_str()));
        assert_eq!(result.expected_hash, None);
        assert_eq!(result.target_hash.as_deref(), Some(after_hash.as_str()));
    }

    #[tokio::test]
    async fn test_apply_package_patch_new_file_overwrites_divergent_existing() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let fresh = b"fresh";
        let after_hash = compute_git_sha256_from_bytes(fresh);

        tokio::fs::write(pkg_dir.path().join("new.js"), b"stale local content")
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&after_hash), fresh)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "new.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: after_hash.clone(),
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(result.success, "expected success: {:?}", result.error);
        assert_eq!(result.files_patched, vec!["new.js".to_string()]);
        assert_eq!(result.applied_via.get("new.js"), Some(&AppliedVia::Blob));
        let written = tokio::fs::read(pkg_dir.path().join("new.js"))
            .await
            .unwrap();
        assert_eq!(written, fresh, "divergent existing content is overwritten");
        // B23: ... but surfaced as a mismatch overwrite (the promoted
        // signature the CLI's `content_mismatch_overwritten` keys on).
        let v = &result.files_verified[0];
        assert_eq!(v.status, VerifyStatus::Ready);
        assert!(v.expected_hash.is_some() && v.current_hash != v.expected_hash);
    }

    /// B23: `--strict` refuses divergent content at a new-file path, like
    /// any other mismatch (CLI_CONTRACT "mismatch policy"), and leaves the
    /// local file untouched.
    #[tokio::test]
    async fn test_apply_package_patch_new_file_collision_refused_under_strict() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let fresh = b"fresh";
        let after_hash = compute_git_sha256_from_bytes(fresh);

        tokio::fs::write(pkg_dir.path().join("new.js"), b"stale local content")
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&after_hash), fresh)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "new.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash,
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            pkg_dir.path(),
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Strict,
        )
        .await;

        assert!(!result.success, "strict refuses a new-file collision");
        let err = result.error.as_deref().unwrap_or_default();
        assert!(err.contains(NEW_FILE_COLLISION_MESSAGE), "{err}");
        assert!(result.files_patched.is_empty());
        let on_disk = tokio::fs::read(pkg_dir.path().join("new.js"))
            .await
            .unwrap();
        assert_eq!(on_disk, b"stale local content", "local file untouched");
    }

    // ── create_dir_all failure inside apply_file_patch_at ────────────

    /// A patch adds a file under a path whose intermediate component
    /// exists as a regular FILE. `create_dir_all` must fail and the error
    /// must propagate (after the mkdir guard restored the ancestor), with
    /// the blocking file untouched and no stage litter left behind.
    #[tokio::test]
    async fn test_apply_file_patch_mkdir_fails_when_parent_component_is_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("blocker"), b"i am a file")
            .await
            .unwrap();

        let patched = b"x";
        let hash = compute_git_sha256_from_bytes(patched);
        let res = apply_file_patch_at(dir.path(), "blocker/new.js", patched, &hash).await;
        assert!(res.is_err(), "mkdir through a regular file must fail");

        // The blocking file is untouched.
        assert_eq!(
            tokio::fs::read(dir.path().join("blocker")).await.unwrap(),
            b"i am a file"
        );

        // No stage litter (stage files are named `.socket-stage-*`).
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.starts_with(".socket-stage-"),
                "stage file leaked into parent dir: {name}"
            );
        }
    }

    /// Same failure with a READ-ONLY blocking file: `nearest_existing_
    /// ancestor` resolves to the blocker itself, the mkdir guard relaxes
    /// its write bit, `create_dir_all` still fails, and the guard must
    /// restore the exact original mode before the error propagates.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_mkdir_failure_restores_readonly_blocker_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        tokio::fs::write(&blocker, b"i am a file").await.unwrap();
        tokio::fs::set_permissions(&blocker, std::fs::Permissions::from_mode(0o444))
            .await
            .unwrap();

        let patched = b"x";
        let hash = compute_git_sha256_from_bytes(patched);
        let res = apply_file_patch_at(dir.path(), "blocker/new.js", patched, &hash).await;
        assert!(res.is_err(), "mkdir through a regular file must fail");

        let mode = tokio::fs::metadata(&blocker)
            .await
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o444,
            "mkdir guard must restore the blocker's original mode on failure"
        );
        assert_eq!(tokio::fs::read(&blocker).await.unwrap(), b"i am a file");
    }

    // ── Package-level unsafe-path rejection ──────────────────────────
    //
    // The file-level twin (`apply_file_patch_at`) has
    // `test_apply_file_patch_rejects_escaping_path`; these exercise the
    // package-level gate in the verify loop of `apply_package_patch_at`,
    // which must abort the whole apply BEFORE any disk write and must not
    // be skippable by --force.

    #[tokio::test]
    async fn test_apply_package_patch_rejects_escaping_manifest_key() {
        let root = tempfile::tempdir().unwrap();
        let pkg = root.path().join("site");
        tokio::fs::create_dir_all(&pkg).await.unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let content = b"pwned";
        let after_hash = compute_git_sha256_from_bytes(content);
        tokio::fs::write(blobs_dir.path().join(&after_hash), content)
            .await
            .unwrap();

        for key in ["../escape.js", "/abs/escape.js", "package//etc/x"] {
            // Warn (default) and Force must BOTH refuse: a path escape is
            // never a legitimate patch target.
            for policy in [MismatchPolicy::Warn, MismatchPolicy::Force] {
                let mut files = HashMap::new();
                files.insert(
                    key.to_string(),
                    PatchFileInfo {
                        before_hash: String::new(),
                        after_hash: after_hash.clone(),
                        mode: None,
                    },
                );
                let result = apply_package_patch(
                    crate::utils::repo_root::ReadScope::Workspace,
                    "pkg:npm/evil@1.0.0",
                    &pkg,
                    &files,
                    &PatchSources::blobs_only(blobs_dir.path()),
                    false,
                    policy,
                )
                .await;
                assert!(!result.success, "{key:?} must be refused under {policy:?}");
                let err = result.error.as_deref().unwrap_or("");
                assert!(
                    err.contains("Refusing patch with unsafe file path"),
                    "{key:?} / {policy:?}: wrong error: {err}"
                );
                assert!(
                    err.contains(key),
                    "{key:?} / {policy:?}: error must name the key: {err}"
                );
                assert!(result.files_patched.is_empty(), "{key:?} / {policy:?}");
            }
        }
        // Nothing was written outside the package dir.
        assert!(!root.path().join("escape.js").exists());
    }

    /// A map with BOTH a valid safe entry and an unsafe key: the rejection
    /// fires in the verify loop before the apply loop runs, so the safe
    /// file must be untouched regardless of HashMap iteration order.
    #[tokio::test]
    async fn test_apply_package_patch_escaping_key_aborts_before_any_write() {
        let root = tempfile::tempdir().unwrap();
        let pkg = root.path().join("site");
        tokio::fs::create_dir_all(&pkg).await.unwrap();
        let blobs_dir = tempfile::tempdir().unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let before_hash = compute_git_sha256_from_bytes(original);
        let after_hash = compute_git_sha256_from_bytes(patched);
        let evil = b"pwned";
        let evil_hash = compute_git_sha256_from_bytes(evil);

        tokio::fs::write(pkg.join("index.js"), original)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&after_hash), patched)
            .await
            .unwrap();
        tokio::fs::write(blobs_dir.path().join(&evil_hash), evil)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash,
                after_hash,
                mode: None,
            },
        );
        files.insert(
            "../escape.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: evil_hash,
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/evil@1.0.0",
            &pkg,
            &files,
            &PatchSources::blobs_only(blobs_dir.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(!result.success);
        assert!(result
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Refusing patch with unsafe file path"));
        assert!(result.files_patched.is_empty());
        // The safe file was never written — the whole apply aborted
        // before the write phase.
        assert_eq!(
            tokio::fs::read(pkg.join("index.js")).await.unwrap(),
            original
        );
        assert!(!root.path().join("escape.js").exists());
    }

    // ── hygiene / hardening pins ─────────────────────────────────────

    /// A manifest key whose parent component is a regular FILE: the open
    /// fails ENOTDIR (Windows: path-not-found), which must read as a
    /// missing file — "File not found" for a pre-existing entry, `Ready` for a new-file entry (the write then fails in mkdir).
    #[tokio::test]
    async fn test_verify_file_patch_parent_is_regular_file_reports_not_found() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("blocker"), b"not a dir")
            .await
            .unwrap();

        let existing = PatchFileInfo {
            before_hash: "aaaa".to_string(),
            after_hash: "bbbb".to_string(),
            mode: None,
        };
        let result = verify_file_patch(dir.path(), "blocker/index.js", &existing).await;
        assert_eq!(result.status, VerifyStatus::NotFound);
        assert_eq!(result.message.as_deref(), Some("File not found"));

        let new_file = PatchFileInfo {
            before_hash: String::new(),
            after_hash: "bbbb".to_string(),
            mode: None,
        };
        let result = verify_file_patch(dir.path(), "blocker/index.js", &new_file).await;
        assert_eq!(result.status, VerifyStatus::Ready);
    }

    /// SECURITY: `afterHash` is joined onto the blobs directory. A committed
    /// manifest carrying `afterHash: "../outside"` must not make apply read
    /// the out-of-tree file and echo its content hash back in the mismatch
    /// error (an oracle): the disk-blob read refuses anything that is not a
    /// 64-hex blob hash before any path is built.
    #[tokio::test]
    async fn test_apply_package_patch_refuses_invalid_blob_hash() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();

        let original = b"original content";
        let outside = b"secret bytes outside the blobs dir";
        let outside_hash = compute_git_sha256_from_bytes(outside);
        tokio::fs::write(pkg_dir.join("index.js"), original)
            .await
            .unwrap();
        // `blobs/../outside` resolves to this file.
        tokio::fs::write(root.path().join("outside"), outside)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(original),
                after_hash: "../outside".to_string(),
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            &pkg_dir,
            &files,
            &PatchSources::blobs_only(&blobs_dir),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(!result.success);
        let err = result.error.unwrap();
        assert!(
            err.contains("Refusing to read blob with invalid hash"),
            "must refuse before joining the path: {err}"
        );
        assert!(
            !err.contains(&outside_hash),
            "the out-of-tree content hash must not leak: {err}"
        );
        assert_eq!(
            tokio::fs::read(pkg_dir.join("index.js")).await.unwrap(),
            original
        );
    }

    /// SECURITY: a symlink planted at `blobs/<afterHash>` (committable next
    /// to the manifest) must not be read through — even when its target
    /// hashes to `afterHash` and the write would otherwise have succeeded.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_package_patch_symlinked_blob_entry_blocked() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        let blobs_dir = root.path().join("blobs");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::create_dir_all(&blobs_dir).await.unwrap();

        let original = b"original content";
        let patched = b"patched content";
        let after_hash = compute_git_sha256_from_bytes(patched);
        tokio::fs::write(pkg_dir.join("index.js"), original)
            .await
            .unwrap();
        tokio::fs::write(root.path().join("secret.txt"), patched)
            .await
            .unwrap();
        std::os::unix::fs::symlink("../secret.txt", blobs_dir.join(&after_hash)).unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(original),
                after_hash,
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/test@1.0.0",
            &pkg_dir,
            &files,
            &PatchSources::blobs_only(&blobs_dir),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Blob is not a regular file"),
            "{:?}",
            result.error
        );
        assert_eq!(
            tokio::fs::read(pkg_dir.join("index.js")).await.unwrap(),
            original,
            "nothing may be written through a symlinked blob entry"
        );
    }

    /// A write failure must surface as itself, not be reported as a
    /// `Failed to read blob …` miss.
    /// `chflags uchg` on the package dir is the unprivileged deterministic
    /// route to a stage-creation failure (the guard defeats 0o555).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn test_apply_write_failure_is_reported_not_masked_as_missing_blob() {
        let (_root, pkg_dir, blobs_dir, files, original) = make_fixture().await;

        let status = std::process::Command::new("chflags")
            .arg("uchg")
            .arg(&pkg_dir)
            .status()
            .expect("chflags must be runnable");
        assert!(status.success(), "chflags uchg failed");

        let sources = PatchSources::blobs_only(&blobs_dir);
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/x@1.0.0",
            &pkg_dir,
            &files,
            &sources,
            false,
            MismatchPolicy::Warn,
        )
        .await;

        // Clear the flag BEFORE any assert can panic, so the TempDir drops.
        let status = std::process::Command::new("chflags")
            .arg("nouchg")
            .arg(&pkg_dir)
            .status()
            .expect("chflags must be runnable");
        assert!(status.success(), "chflags nouchg failed");

        assert!(!result.success);
        let err = result.error.unwrap();
        assert!(
            !err.contains("Failed to read blob"),
            "a write failure must not masquerade as a missing blob: {err}"
        );
        assert!(
            err.contains("Operation not permitted"),
            "the real write error must surface: {err}"
        );
        assert_eq!(
            tokio::fs::read(pkg_dir.join("index.js")).await.unwrap(),
            original
        );
    }

    /// An owner the caller is not privileged to give the stage (`chown(2)`
    /// EPERM: the pre-patch owner is another uid) is reported, not a
    /// failure, and the stage still gets the mode bit-for-bit.
    #[cfg(unix)]
    #[test]
    fn stage_with_an_unrestorable_owner_reports_it_and_keeps_the_mode() {
        use crate::utils::fs::{stage_blocking, StageAttrs, StageSync};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // A root-owned file stands in for "pre-patch owner is another uid".
        let foreign = std::fs::metadata("/etc/hosts").expect("/etc/hosts exists");
        let euid = unsafe { libc::geteuid() };
        if euid == 0 || foreign.uid() == euid {
            eprintln!("skipping: needs an unprivileged caller and a foreign-owned reference");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        let staged = stage_blocking(
            &path,
            b"patched",
            &StageAttrs::of(&foreign),
            StageSync::Batched,
        )
        .expect("an unrestorable owner must not fail the stage");
        assert!(
            staged.owner_error.is_some(),
            "the failed chown must be reported"
        );
        let mode = std::fs::metadata(staged.stage())
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            mode,
            foreign.mode() & 0o7777,
            "the mode is still set after the failed chown"
        );
        staged.discard();
    }

    /// The stage of an existing file carries that file's exact mode before
    /// it is renamed into place, and a patch-added file's stage is `0o444`:
    /// the rename is the only step left, so no interruption can leave the
    /// new bytes under other permission bits.
    #[cfg(unix)]
    #[test]
    fn staged_file_already_has_its_final_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("bin.sh");
        std::fs::write(&script, b"old").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut write = PackageWrite::new();
        let hash = |bytes: &[u8]| compute_git_sha256_from_bytes(bytes);
        write
            .stage_write(dir.path(), "bin.sh", b"new", &hash(b"new"), None)
            .unwrap();
        write
            .stage_write(dir.path(), "added.js", b"added", &hash(b"added"), None)
            .unwrap();
        let mode_of = |op: &FileOp| {
            let stage = op.staged.as_ref().unwrap().stage();
            std::fs::metadata(stage).unwrap().permissions().mode() & 0o7777
        };
        assert_eq!(mode_of(&write.ops[0]), 0o755);
        assert_eq!(mode_of(&write.ops[1]), 0o444);
        // Nothing the package holds has changed yet.
        assert_eq!(std::fs::read(&script).unwrap(), b"old");
        assert!(!dir.path().join("added.js").exists());

        write.commit().unwrap();
        assert!(write.close().is_empty());
        let mode = |name: &str| {
            std::fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!((mode("bin.sh"), mode("added.js")), (0o755, 0o444));
        assert_eq!(std::fs::read(&script).unwrap(), b"new");
        assert_eq!(names_in(dir.path()), ["added.js", "bin.sh"]);
    }

    /// The sorted names in `dir`.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A commit that fails on its second file puts the first back: the
    /// very inode it replaced (so its other hard links still reach it), a
    /// planned delete undone, a created directory removed, no stage or
    /// saved original left behind, and the error names the file.
    #[cfg(unix)]
    #[test]
    fn commit_failing_midway_puts_every_file_back() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(pkg.join("lib")).unwrap();
        for (name, mode) in [("a.js", 0o755), ("b.js", 0o644), ("lib/gone.js", 0o600)] {
            std::fs::write(pkg.join(name), format!("old {name}")).unwrap();
            std::fs::set_permissions(pkg.join(name), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        // A store sibling of `a.js`: the same inode under another name.
        let sibling = dir.path().join("store-a.js");
        std::fs::hard_link(pkg.join("a.js"), &sibling).unwrap();
        let inode = std::fs::metadata(&sibling).unwrap().ino();

        let hash = |bytes: &[u8]| compute_git_sha256_from_bytes(bytes);
        let mut write = PackageWrite::new();
        write.stage_delete(&pkg, "lib/gone.js").unwrap();
        write
            .stage_write(&pkg, "a.js", b"new a", &hash(b"new a"), None)
            .unwrap();
        write
            .stage_write(&pkg, "new/dir/added.js", b"added", &hash(b"added"), None)
            .unwrap();
        write
            .stage_write(&pkg, "b.js", b"new b", &hash(b"new b"), None)
            .unwrap();
        // The last rename has nothing to rename: its stage is gone.
        std::fs::remove_file(write.ops[3].staged.as_ref().unwrap().stage()).unwrap();

        let err = write.commit().expect_err("the fourth change cannot commit");
        assert_eq!(err.file.as_deref(), Some("b.js"));
        assert!(err.not_restored.is_empty(), "{:?}", err.not_restored);
        drop(write);

        for (name, mode) in [("a.js", 0o755), ("b.js", 0o644), ("lib/gone.js", 0o600)] {
            let meta = std::fs::metadata(pkg.join(name)).unwrap();
            assert_eq!(
                std::fs::read(pkg.join(name)).unwrap(),
                format!("old {name}").as_bytes()
            );
            assert_eq!(meta.permissions().mode() & 0o7777, mode, "{name}");
        }
        assert_eq!(
            std::fs::metadata(pkg.join("a.js")).unwrap().ino(),
            inode,
            "the original inode is back, still linked to its store sibling"
        );
        assert_eq!(std::fs::read(&sibling).unwrap(), b"old a.js");
        assert_eq!(names_in(&pkg), ["a.js", "b.js", "lib"]);
        assert_eq!(names_in(&pkg.join("lib")), ["gone.js"]);
    }

    /// A package with one module and, in a directory of its own, a file
    /// the package is whole without (a PyPI `RECORD`).
    fn package_with_an_optional_file(root: &Path) -> (PathBuf, PathBuf) {
        let (pkg, meta) = (root.join("pkg"), root.join("meta"));
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(pkg.join("a.py"), b"old a").unwrap();
        std::fs::write(meta.join("RECORD"), b"old record").unwrap();
        (pkg, meta)
    }

    /// An optional change is staged, committed and undone with the
    /// package's own: one write, the optional file renamed last.
    #[test]
    fn an_optional_change_is_committed_and_undone_with_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let (pkg, meta) = package_with_an_optional_file(dir.path());
        let hash = |bytes: &[u8]| compute_git_sha256_from_bytes(bytes);
        let mut write = PackageWrite::new();
        write
            .stage_write(&pkg, "a.py", b"new a", &hash(b"new a"), None)
            .unwrap();
        write
            .stage_optional_write(&meta, "RECORD", b"new record", &hash(b"new record"))
            .unwrap();
        assert!(!write.ops[0].optional && write.ops[1].optional);

        write.commit().unwrap();
        assert_eq!(write.optional_failure(), None);
        assert_eq!(std::fs::read(pkg.join("a.py")).unwrap(), b"new a");
        assert_eq!(std::fs::read(meta.join("RECORD")).unwrap(), b"new record");

        assert!(write.undo().is_empty());
        drop(write);
        assert_eq!(std::fs::read(pkg.join("a.py")).unwrap(), b"old a");
        assert_eq!(std::fs::read(meta.join("RECORD")).unwrap(), b"old record");
        assert_eq!(names_in(&pkg), ["a.py"]);
        assert_eq!(names_in(&meta), ["RECORD"]);
    }

    /// An optional change is staged, and its original set aside, under
    /// names of its own, so that what an interrupted write left of it can
    /// be removed at any age without ever taking the stage of a file of a
    /// package: [`sweep_optional_leftovers`] removes those names, of that
    /// file, and nothing else.
    #[tokio::test]
    async fn an_optional_change_has_names_of_its_own_and_only_those_are_swept() {
        let dir = tempfile::tempdir().unwrap();
        let (pkg, meta) = package_with_an_optional_file(dir.path());
        let hash = |bytes: &[u8]| compute_git_sha256_from_bytes(bytes);
        let mut write = PackageWrite::new();
        write
            .stage_write(&pkg, "a.py", b"new a", &hash(b"new a"), None)
            .unwrap();
        write
            .stage_optional_write(&meta, "RECORD", b"new record", &hash(b"new record"))
            .unwrap();
        let stage_name = |index: usize| {
            let stage = write.ops[index].staged.as_ref().unwrap().stage();
            stage.file_name().unwrap().to_string_lossy().into_owned()
        };
        assert!(
            stage_name(0).starts_with(".socket-stage-a.py-"),
            "{}",
            stage_name(0)
        );
        assert!(
            stage_name(1).starts_with(".socket-optional-stage-RECORD-"),
            "{}",
            stage_name(1)
        );
        drop(write);
        assert_eq!(names_in(&meta), ["RECORD"]);

        let uuid = uuid::Uuid::new_v4();
        let kept = [
            "RECORD".to_string(),
            // A package file's stage and set-aside original.
            format!(".socket-stage-RECORD-{uuid}"),
            format!("{SAVED_PREFIX}RECORD-{uuid}"),
            format!("{KEPT_PREFIX}RECORD-{uuid}"),
            // Another optional file's, and names with no uuid.
            format!(".socket-optional-stage-METADATA-{uuid}"),
            format!(".socket-optional-stage-RECORD.bak-{uuid}"),
            ".socket-optional-stage-RECORD-notes".to_string(),
        ];
        for name in &kept[1..] {
            std::fs::write(meta.join(name), b"x").unwrap();
        }
        for name in [
            format!(".socket-optional-stage-RECORD-{uuid}"),
            format!(".socket-optional-orig-RECORD-{uuid}"),
        ] {
            std::fs::write(meta.join(name), b"left by a killed run").unwrap();
        }
        // A directory under a leftover's name is not one.
        let dir_name = format!(".socket-optional-stage-RECORD-{}", uuid::Uuid::new_v4());
        std::fs::create_dir(meta.join(&dir_name)).unwrap();

        sweep_optional_leftovers(&meta, "RECORD").await;
        let mut expected: Vec<String> = kept.to_vec();
        expected.push(dir_name);
        expected.sort();
        assert_eq!(names_in(&meta), expected);
    }

    /// An optional change of a file the write already changes is refused:
    /// renamed last, it would replace what the package's own change put
    /// there.
    #[test]
    fn an_optional_change_of_a_file_the_write_already_changes_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (_, meta) = package_with_an_optional_file(dir.path());
        let hash = |bytes: &[u8]| compute_git_sha256_from_bytes(bytes);
        let mut write = PackageWrite::new();
        write
            .stage_write(&meta, "RECORD", b"the patch's", &hash(b"the patch's"), None)
            .unwrap();
        for spelling in ["RECORD", "record"] {
            write
                .stage_optional_write(&meta, spelling, b"planned", &hash(b"planned"))
                .expect_err(spelling);
        }
        assert_eq!(write.ops.len(), 1);
        write.commit().unwrap();
        assert_eq!(write.optional_failure(), None);
        drop(write);
        assert_eq!(std::fs::read(meta.join("RECORD")).unwrap(), b"the patch's");
        assert_eq!(names_in(&meta), ["RECORD"]);
    }

    /// An optional change that cannot be renamed into place fails nothing:
    /// the package's own files are committed, the optional file keeps what
    /// it held, the reason is kept for the caller, and closing the write
    /// leaves no stage or set-aside copy beside it. An undo then puts the
    /// package's files back and leaves the optional file alone.
    #[test]
    fn an_optional_change_that_cannot_be_made_fails_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (pkg, meta) = package_with_an_optional_file(dir.path());
        let hash = |bytes: &[u8]| compute_git_sha256_from_bytes(bytes);
        let mut write = PackageWrite::new();
        write
            .stage_write(&pkg, "a.py", b"new a", &hash(b"new a"), None)
            .unwrap();
        write
            .stage_optional_write(&meta, "RECORD", b"new record", &hash(b"new record"))
            .unwrap();
        // Its rename has nothing to rename: the stage is gone.
        std::fs::remove_file(write.ops[1].staged.as_ref().unwrap().stage()).unwrap();

        write.commit().expect("the package is whole without it");
        assert!(write.optional_failure().is_some());
        assert_eq!(std::fs::read(pkg.join("a.py")).unwrap(), b"new a");
        assert_eq!(std::fs::read(meta.join("RECORD")).unwrap(), b"old record");

        assert!(write.undo().is_empty());
        assert!(write.close().is_empty());
        assert_eq!(std::fs::read(pkg.join("a.py")).unwrap(), b"old a");
        assert_eq!(std::fs::read(meta.join("RECORD")).unwrap(), b"old record");
        assert_eq!(names_in(&pkg), ["a.py"]);
        assert_eq!(names_in(&meta), ["RECORD"]);
    }

    /// An optional change whose original cannot even be set aside (here:
    /// a directory sits where the file should be) is skipped before any
    /// file changes, and an undo of the write does not take it for a file
    /// the write created.
    #[test]
    fn an_optional_change_whose_original_cannot_be_set_aside_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let (pkg, meta) = package_with_an_optional_file(dir.path());
        std::fs::remove_file(meta.join("RECORD")).unwrap();
        std::fs::create_dir(meta.join("RECORD")).unwrap();
        let hash = |bytes: &[u8]| compute_git_sha256_from_bytes(bytes);
        let mut write = PackageWrite::new();
        write
            .stage_write(&pkg, "a.py", b"new a", &hash(b"new a"), None)
            .unwrap();
        write
            .stage_optional_write(&meta, "RECORD", b"new record", &hash(b"new record"))
            .unwrap();

        write.commit().expect("the package is whole without it");
        assert!(write.optional_failure().is_some());
        assert_eq!(std::fs::read(pkg.join("a.py")).unwrap(), b"new a");
        assert!(write.undo().is_empty(), "nothing of it to put back");
        drop(write);
        assert!(meta.join("RECORD").is_dir());
        assert_eq!(names_in(&meta), ["RECORD"]);
        assert_eq!(std::fs::read(pkg.join("a.py")).unwrap(), b"old a");
    }

    /// A file of the package that cannot be committed still fails the
    /// write, with the optional change behind it never made.
    #[test]
    fn a_failed_package_file_leaves_the_optional_change_unmade() {
        let dir = tempfile::tempdir().unwrap();
        let (pkg, meta) = package_with_an_optional_file(dir.path());
        let hash = |bytes: &[u8]| compute_git_sha256_from_bytes(bytes);
        let mut write = PackageWrite::new();
        write
            .stage_write(&pkg, "a.py", b"new a", &hash(b"new a"), None)
            .unwrap();
        write
            .stage_optional_write(&meta, "RECORD", b"new record", &hash(b"new record"))
            .unwrap();
        std::fs::remove_file(write.ops[0].staged.as_ref().unwrap().stage()).unwrap();

        let err = write.commit().expect_err("a.py cannot commit");
        assert_eq!(err.file.as_deref(), Some("a.py"));
        drop(write);
        assert_eq!(std::fs::read(pkg.join("a.py")).unwrap(), b"old a");
        assert_eq!(std::fs::read(meta.join("RECORD")).unwrap(), b"old record");
        assert_eq!(names_in(&meta), ["RECORD"]);
    }

    /// What an interrupted write left beside a patch's files is swept once
    /// it is old enough: stages and set-aside originals by their exact
    /// names, never a fresh one, a directory or any other file.
    #[tokio::test]
    async fn stale_stages_are_swept_by_name_and_age() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path();
        std::fs::create_dir_all(pkg.join("lib")).unwrap();
        let uuid = uuid::Uuid::new_v4();
        let stage = format!(".socket-stage-a.js-{uuid}");
        let saved = format!(".socket-orig-a.js-{uuid}");
        let nested = format!("lib/.socket-stage-b.js-{uuid}");
        let kept = [
            "a.js".to_string(),
            ".socket-stage-notes".to_string(),
            format!(".socket-stage--{uuid}"),
            format!(".socket-other-a.js-{uuid}"),
            // The original a failed undo could not put back.
            format!("{KEPT_PREFIX}a.js-{uuid}"),
        ];
        for name in [&stage, &saved, &nested].into_iter().chain(&kept) {
            std::fs::write(pkg.join(name), b"x").unwrap();
        }
        let stage_dir = format!(".socket-stage-dir-{uuid}");
        std::fs::create_dir(pkg.join(&stage_dir)).unwrap();
        let files: HashMap<String, PatchFileInfo> = ["package/a.js", "package/lib/b.js"]
            .into_iter()
            .map(|key| {
                let info = PatchFileInfo {
                    before_hash: String::new(),
                    after_hash: String::new(),
                    mode: None,
                };
                (key.to_string(), info)
            })
            .collect();

        sweep_stale_stages(pkg, &files, STALE_STAGE_AGE).await;
        assert!(pkg.join(&stage).exists(), "a fresh stage may be in use");

        sweep_stale_stages(pkg, &files, std::time::Duration::ZERO).await;
        let mut expected: Vec<String> = kept.to_vec();
        expected.extend([stage_dir, "lib".to_string()]);
        expected.sort();
        assert_eq!(names_in(pkg), expected);
        assert!(names_in(&pkg.join("lib")).is_empty());
    }

    /// Where an original cannot be hard-linked aside, a private copy with
    /// its mode stands in, and an undo puts those bytes and that mode back.
    #[cfg(unix)]
    #[test]
    fn save_original_falls_back_to_a_copy() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("a.js");
        std::fs::write(&dest, b"old").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o750)).unwrap();
        // A name that already exists: `hard_link` refuses it, as a
        // filesystem without hard links refuses every one.
        let saved = dir.path().join("saved");
        std::fs::write(&saved, b"in the way").unwrap();

        save_original(&dest, &saved, side_prefixes(false).0).unwrap();
        assert_eq!(std::fs::read(&saved).unwrap(), b"old");
        let mode = std::fs::metadata(&saved).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o750);
        assert_eq!(names_in(dir.path()), ["a.js", "saved"]);
    }

    /// The copy that stands in for a hard link of an optional change's
    /// original is staged under the change's own stage name. A run killed
    /// before the copy gets its final name leaves it there, and the sweep
    /// of an interrupted optional change removes it at once: under a
    /// package file's stage name it would sit in the directory (a PyPI
    /// `.dist-info`) for good, since nothing sweeps that directory for
    /// package stages. A package file's copy keeps the package name, which
    /// that sweep never takes.
    #[tokio::test]
    async fn the_copy_of_an_optional_changes_original_is_swept_with_its_stage() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("RECORD");
        std::fs::write(&dest, b"rows").unwrap();
        let stage_name = |copy: &crate::utils::fs::Staged| {
            let name = copy.stage().file_name().unwrap();
            name.to_string_lossy().into_owned()
        };

        // What a kill between the copy and its rename leaves.
        let copy = copy_original(&dest, side_prefixes(true).0).unwrap();
        let name = stage_name(&copy);
        assert!(name.starts_with(".socket-optional-stage-RECORD-"), "{name}");
        assert_eq!(std::fs::read(copy.stage()).unwrap(), b"rows");
        sweep_optional_leftovers(dir.path(), "RECORD").await;
        assert_eq!(names_in(dir.path()), ["RECORD"]);

        let copy = copy_original(&dest, side_prefixes(false).0).unwrap();
        let name = stage_name(&copy);
        assert!(name.starts_with(".socket-stage-RECORD-"), "{name}");
        sweep_optional_leftovers(dir.path(), "RECORD").await;
        assert_eq!(names_in(dir.path()), [name.as_str(), "RECORD"]);
    }

    /// The store fan-out merge: a failed copy fails the whole result with the
    /// `store copy … failed to patch` note; a copy that patched fine but
    /// could not restore ownership keeps `success` and appends the advisory
    /// verbatim (it already names the copy's file path); a copy's `--force`
    /// all-skipped note is NOT carried (it describes the copy alone).
    #[test]
    fn store_copy_fold_carries_ownership_advisories_and_failures() {
        let copy = Path::new("/store/pkg@1.0.0_peer");
        let clean = || ApplyResult {
            package_key: "pkg:npm/a@1.0.0".to_string(),
            package_path: "/store/pkg@1.0.0".to_string(),
            success: true,
            files_verified: vec![],
            files_patched: vec![],
            applied_via: HashMap::new(),
            error: None,
            sidecar: None,
            cause: None,
        };

        let mut primary = clean();
        crate::patch::store_copies::fold(&mut primary, copy, clean());
        assert!(primary.success && primary.error.is_none());

        let advisory = format!(
            "/store/pkg@1.0.0_peer/index.js: patched, but {OWNERSHIP_NOT_RESTORED_MARKER} to uid 1 gid 2: EPERM"
        );
        let mut primary = clean();
        crate::patch::store_copies::fold(
            &mut primary,
            copy,
            ApplyResult {
                error: Some(advisory.clone()),
                ..clean()
            },
        );
        assert!(primary.success, "an advisory never fails the result");
        assert_eq!(primary.error.as_deref(), Some(advisory.as_str()));

        let mut primary = clean();
        crate::patch::store_copies::fold(
            &mut primary,
            copy,
            ApplyResult {
                error: Some(format!("1 patch file {FILES_SKIPPED_MARKER}: index.js")),
                ..clean()
            },
        );
        assert!(
            primary.success && primary.error.is_none(),
            "a copy-only skip note is dropped"
        );

        let mut primary = clean();
        crate::patch::store_copies::fold(
            &mut primary,
            copy,
            ApplyResult {
                success: false,
                error: Some("boom".to_string()),
                ..clean()
            },
        );
        assert!(!primary.success);
        assert_eq!(
            primary.error.as_deref(),
            Some("store copy /store/pkg@1.0.0_peer failed to patch: boom")
        );
    }

    /// Lay out one shared store package with `index.js` (original bytes)
    /// and link it into two projects' install dirs, the way pnpm's global
    /// virtual store (#361) and PDM's symlink cache (#332) do. Returns
    /// (root, [project A, project B] package roots, file key, blobs dir,
    /// files, original, patched). The package root is what the crawlers
    /// hand apply: the linked `node_modules/<dep>` for npm, but the
    /// `site-packages` dir for PyPI, whose keys are `<pkg>/<file>`.
    #[cfg(unix)]
    fn shared_store_fixture(
        pdm: bool,
    ) -> (
        tempfile::TempDir,
        [std::path::PathBuf; 2],
        String,
        std::path::PathBuf,
        HashMap<String, PatchFileInfo>,
        Vec<u8>,
        Vec<u8>,
    ) {
        use crate::patch::shared_store::test_support::{make_pdm_cache_entry, make_pnpm_gvs};
        let root = tempfile::tempdir().unwrap();
        let store_pkg = if pdm {
            make_pdm_cache_entry(root.path())
        } else {
            make_pnpm_gvs(root.path())
        };
        let original = b"original shared bytes".to_vec();
        let patched = b"PATCHED shared bytes".to_vec();
        std::fs::write(store_pkg.join("index.js"), &original).unwrap();
        let roots = ["a", "b"].map(|p| {
            let install_dir = if pdm {
                root.path()
                    .join(p)
                    .join(".venv/lib/python3.11/site-packages")
            } else {
                root.path().join(p).join("node_modules")
            };
            std::fs::create_dir_all(&install_dir).unwrap();
            let link = install_dir.join(store_pkg.file_name().unwrap());
            std::os::unix::fs::symlink(&store_pkg, &link).unwrap();
            if pdm {
                install_dir
            } else {
                link
            }
        });
        let key = if pdm { "urllib3/index.js" } else { "index.js" }.to_string();
        let blobs = root.path().join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        let before_hash = compute_git_sha256_from_bytes(&original);
        let after_hash = compute_git_sha256_from_bytes(&patched);
        std::fs::write(blobs.join(&before_hash), &original).unwrap();
        std::fs::write(blobs.join(&after_hash), &patched).unwrap();
        let mut files = HashMap::new();
        files.insert(
            key.clone(),
            PatchFileInfo {
                before_hash,
                after_hash,
                mode: None,
            },
        );
        (root, roots, key, blobs, files, original, patched)
    }

    /// #361 / #332: agent apply must not write through a package directory
    /// that is a link into a store shared with other projects. It fails
    /// closed (dry run included), and the other project keeps its bytes.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_refuses_shared_store_package_dir() {
        for (pdm, purl) in [
            (false, "pkg:npm/left-pad@1.3.0"),
            (true, "pkg:pypi/urllib3@1.26.18"),
        ] {
            let (_root, [a, b], key, blobs, files, original, _patched) = shared_store_fixture(pdm);
            let sources = PatchSources::blobs_only(&blobs);
            for dry_run in [true, false] {
                let result = apply_package_patch(
                    crate::utils::repo_root::ReadScope::Workspace,
                    purl,
                    &a,
                    &files,
                    &sources,
                    dry_run,
                    MismatchPolicy::Warn,
                )
                .await;
                assert!(!result.success, "{purl} dry_run={dry_run}: must refuse");
                let err = result.error.unwrap_or_default();
                assert!(
                    err.contains(crate::patch::shared_store::SHARED_STORE_REFUSAL_MARKER),
                    "{purl}: {err}"
                );
                assert!(result.files_patched.is_empty());
            }
            assert_eq!(std::fs::read(b.join(&key)).unwrap(), original, "{purl}");
        }
    }

    /// The same store package already patched (by another project, or by
    /// an apply before this guard existed) is refused too: this project
    /// does not own the shared copy, so it must not record it as patched.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_refuses_already_patched_shared_store_package_dir() {
        let (_root, [a, _b], key, blobs, files, _original, patched) = shared_store_fixture(false);
        std::fs::write(a.join(key), &patched).unwrap();
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/left-pad@1.3.0",
            &a,
            &files,
            &PatchSources::blobs_only(&blobs),
            false,
            MismatchPolicy::Warn,
        )
        .await;
        assert!(!result.success);
    }

    /// #626: agent apply must not write through a `node_modules` link to
    /// first-party source (a workspace member / `file:` dir, scoped or not,
    /// or an `npm link` target outside the project). The user's fork does
    /// not match the patch's beforeHash, which mismatch tolerance would
    /// otherwise overwrite. Refused for every policy, dry run included, and
    /// the fork keeps its bytes.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_refuses_node_modules_link_to_first_party_source() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let ws = root.path().join("ws");
        let nm = ws.join("node_modules");
        std::fs::create_dir_all(nm.join("@acme")).unwrap();
        let member = ws.join("packages").join("left-pad");
        let scoped = ws.join("packages").join("util");
        let checkout = root.path().join("dev").join("left-pad");
        let fork = b"module.exports = 'first-party fork';\n".to_vec();
        for d in [&member, &scoped, &checkout] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("index.js"), &fork).unwrap();
        }
        symlink("../packages/left-pad", nm.join("left-pad")).unwrap();
        symlink("../../packages/util", nm.join("@acme").join("util")).unwrap();
        let linked_nm = root.path().join("app").join("node_modules");
        std::fs::create_dir_all(&linked_nm).unwrap();
        symlink(&checkout, linked_nm.join("left-pad")).unwrap();

        let upstream = b"upstream original".to_vec();
        let patched = b"upstream PATCHED".to_vec();
        let blobs = root.path().join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        let after_hash = compute_git_sha256_from_bytes(&patched);
        std::fs::write(blobs.join(&after_hash), &patched).unwrap();
        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(&upstream),
                after_hash,
                mode: None,
            },
        );
        let sources = PatchSources::blobs_only(&blobs);
        for (purl, pkg, real) in [
            ("pkg:npm/left-pad@1.3.0", nm.join("left-pad"), &member),
            ("pkg:npm/%40acme/util@1.0.0", nm.join("@acme/util"), &scoped),
            (
                "pkg:npm/left-pad@1.3.0",
                linked_nm.join("left-pad"),
                &checkout,
            ),
        ] {
            for policy in [MismatchPolicy::Warn, MismatchPolicy::Force] {
                for dry_run in [true, false] {
                    let result = apply_package_patch(
                        crate::utils::repo_root::ReadScope::Workspace,
                        purl,
                        &pkg,
                        &files,
                        &sources,
                        dry_run,
                        policy,
                    )
                    .await;
                    assert!(!result.success, "{}: must refuse", pkg.display());
                    let err = result.error.unwrap_or_default();
                    assert!(
                        err.contains(crate::patch::shared_store::LINKED_SOURCE_REFUSAL_MARKER),
                        "{}: {err}",
                        pkg.display()
                    );
                    assert!(result.files_patched.is_empty());
                }
            }
            assert_eq!(std::fs::read(real.join("index.js")).unwrap(), fork);
        }
    }

    /// A per-project pnpm store reached through a symlink is still patched.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_patches_through_per_project_pnpm_link() {
        let root = tempfile::tempdir().unwrap();
        let nm = root.path().join("node_modules");
        let real = nm.join(".pnpm/left-pad@1.3.0/node_modules/left-pad");
        std::fs::create_dir_all(&real).unwrap();
        let original = b"original".to_vec();
        let patched = b"patched!".to_vec();
        std::fs::write(real.join("index.js"), &original).unwrap();
        std::os::unix::fs::symlink(&real, nm.join("left-pad")).unwrap();
        let blobs = root.path().join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        let after_hash = compute_git_sha256_from_bytes(&patched);
        std::fs::write(blobs.join(&after_hash), &patched).unwrap();
        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(&original),
                after_hash,
                mode: None,
            },
        );
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/left-pad@1.3.0",
            &nm.join("left-pad"),
            &files,
            &PatchSources::blobs_only(&blobs),
            false,
            MismatchPolicy::Warn,
        )
        .await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(std::fs::read(real.join("index.js")).unwrap(), patched);
    }

    /// Write `name` (and its parents) under `root` with placeholder bytes.
    async fn touch(root: &Path, names: &[&str]) {
        for name in names {
            let path = root.join(name);
            tokio::fs::create_dir_all(path.parent().unwrap())
                .await
                .unwrap();
            tokio::fs::write(&path, b"pyc").await.unwrap();
        }
    }

    /// #819: rewriting a `.py` file removes the bytecode CPython compiled
    /// from the old source. A timestamp `.pyc` only records the source's
    /// mtime (whole seconds) and size, so a same-size patch in the same
    /// second as the install would otherwise keep the unpatched bytecode
    /// running. Bytecode for other modules (a dotted `mod.x.py` too) and
    /// sourceless `.pyc` files beside the source stay.
    #[tokio::test]
    async fn test_apply_file_patch_py_removes_stale_bytecode() {
        let site = tempfile::tempdir().unwrap();
        let original = b"AUTHOR = 'original'\n";
        let patched = b"AUTHOR = 'patchedX'\n";
        assert_eq!(original.len(), patched.len());
        touch(
            site.path(),
            &[
                "pkg/__pycache__/mod.cpython-311.pyc",
                "pkg/__pycache__/mod.cpython-311.opt-1.pyc",
                "pkg/__pycache__/mod.cpython-313.opt-2.pyc",
                "pkg/__pycache__/modx.cpython-311.pyc",
                "pkg/__pycache__/other.cpython-311.pyc",
                "pkg/__pycache__/mod.x.cpython-311.pyc",
                "pkg/__pycache__/mod.x.cpython-311.opt-1.pyc",
                "pkg/mod.pyc",
            ],
        )
        .await;
        tokio::fs::write(site.path().join("pkg/mod.py"), original)
            .await
            .unwrap();

        apply_file_patch_at(
            site.path(),
            "pkg/mod.py",
            patched,
            &compute_git_sha256_from_bytes(patched),
        )
        .await
        .unwrap();

        let pkg = site.path().join("pkg");
        assert_eq!(std::fs::read(pkg.join("mod.py")).unwrap(), patched);
        for stale in [
            "__pycache__/mod.cpython-311.pyc",
            "__pycache__/mod.cpython-311.opt-1.pyc",
            "__pycache__/mod.cpython-313.opt-2.pyc",
        ] {
            assert!(!pkg.join(stale).exists(), "{stale} must be removed");
        }
        for kept in [
            "__pycache__/modx.cpython-311.pyc",
            "__pycache__/other.cpython-311.pyc",
            "__pycache__/mod.x.cpython-311.pyc",
            "__pycache__/mod.x.cpython-311.opt-1.pyc",
            "mod.pyc",
        ] {
            assert!(pkg.join(kept).exists(), "{kept} must be kept");
        }
    }

    /// #819: a top-level module (`six.py` directly in site-packages) has
    /// its bytecode in site-packages' own `__pycache__`.
    #[tokio::test]
    async fn test_apply_file_patch_top_level_py_removes_stale_bytecode() {
        let site = tempfile::tempdir().unwrap();
        let patched = b"x = 2\n";
        touch(site.path(), &["__pycache__/six.cpython-312.pyc"]).await;
        tokio::fs::write(site.path().join("six.py"), b"x = 1\n")
            .await
            .unwrap();

        apply_file_patch_at(
            site.path(),
            "six.py",
            patched,
            &compute_git_sha256_from_bytes(patched),
        )
        .await
        .unwrap();

        assert!(!site.path().join("__pycache__/six.cpython-312.pyc").exists());
    }

    /// Only a `.py` write touches bytecode: patching `mod.js` (or
    /// `mod.pyi`) leaves `mod.*.pyc` alone.
    #[tokio::test]
    async fn test_apply_file_patch_non_py_keeps_bytecode() {
        let site = tempfile::tempdir().unwrap();
        let patched = b"patched";
        touch(site.path(), &["pkg/__pycache__/mod.cpython-311.pyc"]).await;
        for name in ["pkg/mod.js", "pkg/mod.pyi"] {
            tokio::fs::write(site.path().join(name), b"original")
                .await
                .unwrap();
            apply_file_patch_at(
                site.path(),
                name,
                patched,
                &compute_git_sha256_from_bytes(patched),
            )
            .await
            .unwrap();
        }

        assert!(site
            .path()
            .join("pkg/__pycache__/mod.cpython-311.pyc")
            .exists());
    }

    /// A read-only `__pycache__` (a root-owned system site-packages, or a
    /// Nix/Go-style read-only tree) is relaxed for the delete and put back
    /// exactly as found.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_apply_file_patch_py_removes_bytecode_in_readonly_cache() {
        use std::os::unix::fs::PermissionsExt;
        let site = tempfile::tempdir().unwrap();
        let patched = b"x = 2\n";
        let cache = site.path().join("__pycache__");
        touch(site.path(), &["__pycache__/m.cpython-312.pyc"]).await;
        tokio::fs::write(site.path().join("m.py"), b"x = 1\n")
            .await
            .unwrap();
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o555)).unwrap();

        apply_file_patch_at(
            site.path(),
            "m.py",
            patched,
            &compute_git_sha256_from_bytes(patched),
        )
        .await
        .unwrap();

        let mode = std::fs::metadata(&cache).unwrap().permissions().mode() & 0o777;
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!cache.join("m.cpython-312.pyc").exists());
        assert_eq!(mode, 0o555, "the cache dir mode must be restored");
    }

    /// #819: a re-run over a module an earlier release already patched
    /// (without dropping its bytecode) removes the bytecode that predates
    /// the patched source, and keeps bytecode compiled after it.
    #[tokio::test]
    async fn test_apply_already_patched_py_removes_older_bytecode() {
        use std::time::{Duration, SystemTime};
        let site = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let patched = b"x = 2\n";
        let source = site.path().join("pkg/mod.py");
        let cache = site.path().join("pkg/__pycache__");
        touch(
            site.path(),
            &[
                "pkg/__pycache__/mod.cpython-311.pyc",
                "pkg/__pycache__/mod.cpython-312.pyc",
            ],
        )
        .await;
        tokio::fs::write(&source, patched).await.unwrap();
        let mtime = SystemTime::now() - Duration::from_secs(60);
        let set = |path: &Path, t: SystemTime| {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(t)
                .unwrap();
        };
        set(&source, mtime);
        set(
            &cache.join("mod.cpython-311.pyc"),
            mtime - Duration::from_secs(1),
        );
        set(
            &cache.join("mod.cpython-312.pyc"),
            mtime + Duration::from_secs(1),
        );
        let mut files = HashMap::new();
        files.insert(
            "pkg/mod.py".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(b"x = 1\n"),
                after_hash: compute_git_sha256_from_bytes(patched),
                mode: None,
            },
        );

        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:pypi/pkg@1.0.0",
            site.path(),
            &files,
            &PatchSources::blobs_only(blobs.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;

        assert!(result.success, "{:?}", result.error);
        assert!(result.files_patched.is_empty());
        assert!(!cache.join("mod.cpython-311.pyc").exists());
        assert!(cache.join("mod.cpython-312.pyc").exists());
    }

    #[test]
    fn test_is_bytecode_of() {
        assert!(is_bytecode_of("six.cpython-311.pyc", "six"));
        assert!(is_bytecode_of("six.pypy39.opt-1.pyc", "six"));
        assert!(!is_bytecode_of("six.pyc", "six"));
        assert!(!is_bytecode_of("sixx.cpython-311.pyc", "six"));
        assert!(!is_bytecode_of("six.moves.cpython-311.pyc", "six"));
        assert!(!is_bytecode_of("six.cpython-311.opt-1.x.pyc", "six"));
        assert!(!is_bytecode_of("six.cpython-311.pyo", "six"));
    }

    #[test]
    fn test_advisory_warning_codes() {
        let ownership =
            format!("a.js: patched, but {OWNERSHIP_NOT_RESTORED_MARKER} to uid 1 gid 2: EPERM");
        let bytecode = format!("{STALE_BYTECODE_NOT_REMOVED_MARKER} (x.pyc: EACCES); Python may keep running the old code until it is deleted");
        assert_eq!(
            advisory_warning_codes(&ownership),
            ["ownership_not_restored"]
        );
        assert_eq!(
            advisory_warning_codes(&bytecode),
            ["stale_bytecode_not_removed"]
        );
        assert_eq!(
            advisory_warning_codes(&format!("{ownership}; {bytecode}")),
            ["ownership_not_restored", "stale_bytecode_not_removed"]
        );
        assert_eq!(
            advisory_warning_codes(&format!("1 patch file {FILES_SKIPPED_MARKER}: a.js")),
            ["patch_files_skipped"]
        );
        assert!(advisory_warning_codes("some other note").is_empty());
    }

    /// The tarball bytes of a bin published from Windows (CRLF shebang),
    /// and the bytes npm's `bin-links` `fixBin` leaves on disk for it on
    /// Linux and macOS: only the first line's `\r` is dropped (#1756).
    const CRLF_BIN_BEFORE: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(\"hi\");\r\n";
    const CRLF_BIN_AFTER: &[u8] =
        b"#!/usr/bin/env node\r\nconsole.log(\"hi\");\r\n// SOCKET-PATCHED\r\n";
    const NPM_BIN_BEFORE: &[u8] = b"#!/usr/bin/env node\nconsole.log(\"hi\");\r\n";
    const NPM_BIN_AFTER: &[u8] =
        b"#!/usr/bin/env node\nconsole.log(\"hi\");\r\n// SOCKET-PATCHED\r\n";

    fn crlf_bin_files() -> HashMap<String, PatchFileInfo> {
        HashMap::from([(
            "package/cli.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(CRLF_BIN_BEFORE),
                after_hash: compute_git_sha256_from_bytes(CRLF_BIN_AFTER),
                mode: None,
            },
        )])
    }

    async fn crlf_bin_blobs() -> tempfile::TempDir {
        let blobs = tempfile::tempdir().unwrap();
        for bytes in [CRLF_BIN_BEFORE, CRLF_BIN_AFTER] {
            tokio::fs::write(
                blobs.path().join(compute_git_sha256_from_bytes(bytes)),
                bytes,
            )
            .await
            .unwrap();
        }
        blobs
    }

    /// Regression (#1756): a pristine npm install of a CRLF-shebang bin is
    /// the original, and its patched twin is already patched.
    #[tokio::test]
    async fn verify_accepts_npm_fixed_crlf_shebang() {
        let files = crlf_bin_files();
        let info = &files["package/cli.js"];
        let pkg = tempfile::tempdir().unwrap();
        tokio::fs::write(pkg.path().join("cli.js"), NPM_BIN_BEFORE)
            .await
            .unwrap();
        let ready = verify_file_patch(pkg.path(), "package/cli.js", info).await;
        assert_eq!(ready.status, VerifyStatus::Ready, "{ready:?}");
        assert_eq!(ready.expected_hash, None, "no mismatch warning: {ready:?}");

        tokio::fs::write(pkg.path().join("cli.js"), NPM_BIN_AFTER)
            .await
            .unwrap();
        let done = verify_file_patch(pkg.path(), "package/cli.js", info).await;
        assert_eq!(done.status, VerifyStatus::AlreadyPatched, "{done:?}");
    }

    /// Regression (#1756): strict apply patches an npm-fixed bin and keeps
    /// its shebang LF-terminated, so the bin still runs; a second apply is
    /// a no-op.
    #[tokio::test]
    async fn apply_patches_npm_fixed_bin_and_keeps_it_runnable() {
        let files = crlf_bin_files();
        let blobs = crlf_bin_blobs().await;
        let pkg = tempfile::tempdir().unwrap();
        tokio::fs::write(pkg.path().join("cli.js"), NPM_BIN_BEFORE)
            .await
            .unwrap();
        let sources = PatchSources::blobs_only(blobs.path());
        let res = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/crlfbin@1.0.0",
            pkg.path(),
            &files,
            &sources,
            false,
            MismatchPolicy::Strict,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert_eq!(res.files_patched, vec!["package/cli.js".to_string()]);
        assert_eq!(
            tokio::fs::read(pkg.path().join("cli.js")).await.unwrap(),
            NPM_BIN_AFTER
        );

        let again = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/crlfbin@1.0.0",
            pkg.path(),
            &files,
            &sources,
            false,
            MismatchPolicy::Strict,
        )
        .await;
        assert!(again.success, "{again:?}");
        assert!(again.files_patched.is_empty(), "{again:?}");
    }

    /// Regression (#1756): overwriting a drifted npm bin with consent
    /// writes the patched content with npm's LF shebang, never a
    /// `#!/usr/bin/env node\r` line `env` can't run.
    #[tokio::test]
    async fn consent_overwrite_of_npm_bin_keeps_lf_shebang() {
        let files = crlf_bin_files();
        let blobs = crlf_bin_blobs().await;
        let pkg = tempfile::tempdir().unwrap();
        tokio::fs::write(
            pkg.path().join("cli.js"),
            b"#!/usr/bin/env node\nconsole.log(\"edited\");\n",
        )
        .await
        .unwrap();
        let res = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/crlfbin@1.0.0",
            pkg.path(),
            &files,
            &PatchSources::blobs_only(blobs.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;
        assert!(res.success, "{res:?}");
        // Still a disclosed overwrite of unknown content.
        assert!(res.files_verified[0].expected_hash.is_some(), "{res:?}");
        assert_eq!(
            tokio::fs::read(pkg.path().join("cli.js")).await.unwrap(),
            NPM_BIN_AFTER
        );
    }

    /// Regression (#1756): a superseding patch replaces an earlier Socket
    /// patch npm installed in its LF-shebang form, as it replaces the
    /// earlier patch's exact bytes.
    #[tokio::test]
    async fn socket_content_policy_knows_npm_fixed_socket_blob() {
        let files = crlf_bin_files();
        let blobs = crlf_bin_blobs().await;
        let earlier: &[u8] = b"#!/usr/bin/env node\r\nconsole.log(\"v1\");\r\n";
        tokio::fs::write(
            blobs.path().join(compute_git_sha256_from_bytes(earlier)),
            earlier,
        )
        .await
        .unwrap();
        let pkg = tempfile::tempdir().unwrap();
        tokio::fs::write(
            pkg.path().join("cli.js"),
            b"#!/usr/bin/env node\nconsole.log(\"v1\");\r\n",
        )
        .await
        .unwrap();
        let res = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/crlfbin@1.0.0",
            pkg.path(),
            &files,
            &PatchSources::blobs_only(blobs.path()),
            false,
            MismatchPolicy::SocketContent,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert_eq!(
            tokio::fs::read(pkg.path().join("cli.js")).await.unwrap(),
            NPM_BIN_AFTER
        );
    }

    /// Regression (#1791): v5.0.1 wrote the raw CRLF `afterHash` bytes
    /// over a bin npm had fixed, so it can't run. Apply rewrites it in
    /// npm's form, once.
    #[tokio::test]
    async fn apply_repairs_crlf_bin_left_by_raw_write() {
        let files = crlf_bin_files();
        let blobs = crlf_bin_blobs().await;
        let root = tempfile::tempdir().unwrap();
        // npm linked the bin, so it ran `fixBin` on it at install.
        let pkg = root.path().join("node_modules/crlfbin");
        std::fs::create_dir_all(root.path().join("node_modules/.bin")).unwrap();
        std::fs::write(
            root.path().join("node_modules/.bin/crlfbin"),
            b"node \"$basedir/../crlfbin/cli.js\" \"$@\"",
        )
        .unwrap();
        std::fs::create_dir_all(&pkg).unwrap();
        tokio::fs::write(
            pkg.join("package.json"),
            br#"{"name":"crlfbin","version":"1.0.0","bin":{"crlfbin":"./cli.js"}}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(pkg.join("cli.js"), CRLF_BIN_AFTER)
            .await
            .unwrap();
        let sources = PatchSources::blobs_only(blobs.path());
        let apply = || {
            apply_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/crlfbin@1.0.0",
                &pkg,
                &files,
                &sources,
                false,
                MismatchPolicy::Strict,
            )
        };
        let res = apply().await;
        assert!(res.success, "{res:?}");
        assert_eq!(res.files_patched, vec!["package/cli.js".to_string()]);
        assert_eq!(
            tokio::fs::read(pkg.join("cli.js")).await.unwrap(),
            NPM_BIN_AFTER
        );
        let again = apply().await;
        assert!(again.success, "{again:?}");
        assert!(again.files_patched.is_empty(), "{again:?}");
        assert!(
            !needs_npm_bin_rewrite(
                "pkg:npm/crlfbin@1.0.0",
                &pkg,
                "package/cli.js",
                &files["package/cli.js"]
            )
            .await
        );
    }

    /// The #1791 rewrite is for files the package lists as bins, in npm
    /// packages: npm leaves any other CRLF shebang alone.
    #[tokio::test]
    async fn apply_keeps_crlf_shebang_npm_does_not_fix() {
        let files = crlf_bin_files();
        let blobs = crlf_bin_blobs().await;
        for (purl, manifest) in [
            (
                "pkg:npm/crlfbin@1.0.0",
                &br#"{"name":"crlfbin","version":"1.0.0","bin":{"other":"other.js"}}"#[..],
            ),
            ("pkg:npm/crlfbin@1.0.0", br#"{"name":"crlfbin"}"#),
            (
                "pkg:composer/a/crlfbin@1.0.0",
                br#"{"name":"crlfbin","bin":"cli.js"}"#,
            ),
        ] {
            // npm linked a `crlfbin` bin, but not to this file.
            let root = tempfile::tempdir().unwrap();
            let pkg = root.path().join("node_modules/crlfbin");
            std::fs::create_dir_all(root.path().join("node_modules/.bin")).unwrap();
            std::fs::write(
                root.path().join("node_modules/.bin/crlfbin"),
                b"node \"$basedir/../crlfbin/cli.js\" \"$@\"",
            )
            .unwrap();
            std::fs::create_dir_all(&pkg).unwrap();
            tokio::fs::write(pkg.join("package.json"), manifest)
                .await
                .unwrap();
            tokio::fs::write(pkg.join("cli.js"), CRLF_BIN_AFTER)
                .await
                .unwrap();
            assert!(
                !needs_npm_bin_rewrite(purl, &pkg, "package/cli.js", &files["package/cli.js"])
                    .await
            );
            let res = apply_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                purl,
                &pkg,
                &files,
                &PatchSources::blobs_only(blobs.path()),
                false,
                MismatchPolicy::Strict,
            )
            .await;
            assert!(res.success, "{purl}: {res:?}");
            assert!(res.files_patched.is_empty(), "{purl}: {res:?}");
            assert_eq!(
                tokio::fs::read(pkg.join("cli.js")).await.unwrap(),
                CRLF_BIN_AFTER
            );
        }
    }

    /// Regression (#1804): npm rewrites the shebang only of bins it
    /// links. With `bin-links=false`, or for a `directories.bin` file of a
    /// `file:` tarball install (npm doesn't expand that field from a
    /// tarball), the installed bin keeps its CRLF shebang, so apply writes
    /// the recorded bytes and leaves them alone, and rollback restores the
    /// installed bytes exactly.
    #[tokio::test]
    async fn apply_writes_recorded_bytes_for_bin_npm_did_not_link() {
        for (manifest, rel, linked) in [
            // `npm install --no-bin-links`: no `.bin` at all.
            (
                &br#"{"name":"crlfbin","version":"1.0.0","bin":{"crlfbin":"cli.js"}}"#[..],
                "cli.js",
                None,
            ),
            // `directories.bin` from a tarball: `.bin` holds other bins only.
            (
                br#"{"name":"crlfbin","version":"1.0.0","directories":{"bin":"bin"}}"#,
                "bin/cli.js",
                Some("other"),
            ),
        ] {
            let key = format!("package/{rel}");
            let key = key.as_str();
            let mut files = crlf_bin_files();
            let info = files.remove("package/cli.js").unwrap();
            files.insert(key.to_string(), info);
            let blobs = crlf_bin_blobs().await;
            let root = tempfile::tempdir().unwrap();
            let pkg = root.path().join("node_modules/crlfbin");
            std::fs::create_dir_all(pkg.join("bin")).unwrap();
            if let Some(name) = linked {
                std::fs::create_dir_all(root.path().join("node_modules/.bin")).unwrap();
                std::fs::write(root.path().join("node_modules/.bin").join(name), b"shim").unwrap();
            }
            tokio::fs::write(pkg.join("package.json"), manifest)
                .await
                .unwrap();
            let cli = pkg.join(rel);
            tokio::fs::write(&cli, CRLF_BIN_BEFORE).await.unwrap();
            let sources = PatchSources::blobs_only(blobs.path());
            let apply = || {
                apply_package_patch(
                    crate::utils::repo_root::ReadScope::Workspace,
                    "pkg:npm/crlfbin@1.0.0",
                    &pkg,
                    &files,
                    &sources,
                    false,
                    MismatchPolicy::Strict,
                )
            };
            let res = apply().await;
            assert!(res.success, "{res:?}");
            assert_eq!(res.files_patched, vec![key.to_string()]);
            assert_eq!(
                tokio::fs::read(&cli).await.unwrap(),
                CRLF_BIN_AFTER,
                "{key}"
            );
            assert!(
                !needs_npm_bin_rewrite("pkg:npm/crlfbin@1.0.0", &pkg, key, &files[key]).await,
                "{key}"
            );
            let again = apply().await;
            assert!(again.files_patched.is_empty(), "{again:?}");
            assert_eq!(
                tokio::fs::read(&cli).await.unwrap(),
                CRLF_BIN_AFTER,
                "{key}"
            );

            let rolled = crate::patch::rollback::rollback_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/crlfbin@1.0.0",
                &pkg,
                &files,
                blobs.path(),
                false,
            )
            .await;
            assert!(rolled.success, "{rolled:?}");
            assert_eq!(
                tokio::fs::read(&cli).await.unwrap(),
                CRLF_BIN_BEFORE,
                "rollback is byte-exact: {key}"
            );
        }
    }

    /// A non-npm package keeps the patch's exact bytes on a consent
    /// overwrite: only npm rewrites bin shebangs.
    #[tokio::test]
    async fn consent_overwrite_outside_npm_writes_exact_bytes() {
        let files = crlf_bin_files();
        let blobs = crlf_bin_blobs().await;
        let pkg = tempfile::tempdir().unwrap();
        tokio::fs::write(pkg.path().join("cli.js"), b"#!/usr/bin/env node\nedited\n")
            .await
            .unwrap();
        let res = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:pypi/crlfbin@1.0.0",
            pkg.path(),
            &files,
            &PatchSources::blobs_only(blobs.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert_eq!(
            tokio::fs::read(pkg.path().join("cli.js")).await.unwrap(),
            CRLF_BIN_AFTER
        );
    }

    /// A CRLF-shebang file npm left alone (not a `bin` entry) still
    /// matches the raw hashes and gets the patch's exact bytes.
    #[tokio::test]
    async fn apply_keeps_exact_bytes_for_unfixed_crlf_file() {
        let files = crlf_bin_files();
        let blobs = crlf_bin_blobs().await;
        let pkg = tempfile::tempdir().unwrap();
        tokio::fs::write(pkg.path().join("cli.js"), CRLF_BIN_BEFORE)
            .await
            .unwrap();
        let res = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            "pkg:npm/crlfbin@1.0.0",
            pkg.path(),
            &files,
            &PatchSources::blobs_only(blobs.path()),
            false,
            MismatchPolicy::Strict,
        )
        .await;
        assert!(res.success, "{res:?}");
        assert_eq!(
            tokio::fs::read(pkg.path().join("cli.js")).await.unwrap(),
            CRLF_BIN_AFTER
        );
    }
}
