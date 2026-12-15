//! Leaf helpers shared by the vendor backends (and [`crate::patch::redirect::golang_local`]).
//!
//! Kept in one place so every backend's shapes stay in lockstep.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;
use toml_edit::{DocumentMut, Item, Table};

use crate::crawlers::python_crawler::canonicalize_pypi_name;
use crate::formats::text::{split_bom, strip_bom, strip_bom_bytes};
use crate::manifest::schema::PatchFileInfo;
use crate::patch::apply::{
    is_safe_relative_subpath, normalize_file_path, ApplyResult, VerifyResult, VerifyStatus,
};
use crate::patch::copy_tree::remove_tree;
use crate::patch::file_hash::compute_file_git_sha256;
use crate::utils::fs::{
    atomic_write_bytes_preserving_mode, first_symlink, open_regular_file_sync,
    read_regular_to_string,
};
use crate::utils::path_spelling::PathNeedle;

use super::state::{VendorEntry, WiringAction, WiringRecord};
use super::{RevertOutcome, VendorOutcome, VendorServiceConfig, VendorWarning};

/// A [`VerifyResult`] reporting `file` as already patched.
fn already_patched_verify(file: &str) -> VerifyResult {
    VerifyResult {
        file: file.to_string(),
        status: VerifyStatus::AlreadyPatched,
        message: None,
        current_hash: None,
        expected_hash: None,
        target_hash: None,
        permissions_only: false,
    }
}

/// Shared helper the vendor backends (and `go_redirect`) delegate to: a
/// success [`ApplyResult`] in which every patched file reads as
/// `AlreadyPatched`, synthesized without running the apply pipeline (the
/// in-sync hot paths, and the service-download paths where trust is the
/// verified artifact integrity rather than a local apply).
pub(crate) fn already_patched_result(
    package_key: &str,
    path: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> ApplyResult {
    let files_verified = files.keys().map(|f| already_patched_verify(f)).collect();
    synthesized_result(package_key, path, files_verified, true, None)
}

/// A verified artifact preview that still needs wiring into the project.
pub(crate) fn preview_result(
    package_key: &str,
    path: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> ApplyResult {
    let mut result = already_patched_result(package_key, path, files);
    for file in &mut result.files_verified {
        file.status = VerifyStatus::Ready;
    }
    result
}

/// Shared helper the vendor backends (and `go_redirect`) delegate to: an
/// [`ApplyResult`] synthesized without running the apply pipeline.
pub(crate) fn synthesized_result(
    package_key: &str,
    path: &Path,
    files_verified: Vec<VerifyResult>,
    success: bool,
    error: Option<String>,
) -> ApplyResult {
    ApplyResult {
        package_key: package_key.to_string(),
        package_path: path.display().to_string(),
        success,
        files_verified,
        files_patched: Vec::new(),
        applied_via: HashMap::new(),
        error,
        sidecar: None,
        cause: None,
    }
}

/// Shared helper the vendor backends delegate to: a [`VendorOutcome::Refused`].
///
/// Every URL quoted in `detail` is redacted, as in
/// [`VendorWarning::new`]: a refusal is the `Cannot vendor …` line and the
/// `error` of a `--json` event, and what it quotes from a lockfile (a
/// Cargo source, a yarn lock key, a registry) can carry credentials.
pub(crate) fn refused(code: &'static str, detail: impl Into<String>) -> VendorOutcome {
    VendorOutcome::Refused {
        code,
        detail: crate::utils::redact::redact_message(detail.into()),
    }
}

/// Shared helper the vendor backends delegate to: a [`VendorOutcome::Done`].
pub(crate) fn done(
    result: ApplyResult,
    entry: Option<VendorEntry>,
    warnings: Vec<VendorWarning>,
) -> VendorOutcome {
    VendorOutcome::Done {
        result,
        entry,
        warnings,
    }
}

/// Refuse network acquisition when offline or without an API client.
pub(crate) fn service_offline_conflict(
    service: Option<&VendorServiceConfig>,
) -> Option<VendorOutcome> {
    let cfg = service?;
    if cfg.offline {
        return Some(refused(
            "vendor_service_offline_conflict",
            "--vendor-source=service needs the network but --offline is set",
        ));
    }
    if cfg.client.is_none() {
        return Some(refused(
            "vendor_prebuilt_required",
            "--vendor-source=service needs the patch service but no API client is configured",
        ));
    }
    None
}

/// Shared helper the vendor backends delegate to: an un-successful
/// [`ApplyResult`] carrying `error`, synthesized without running the apply
/// pipeline.
pub(crate) fn failed_result(package_key: &str, path: &Path, error: String) -> ApplyResult {
    synthesized_result(package_key, path, Vec::new(), false, Some(error))
}

/// The file's indent unit: the leading whitespace of the first indented
/// line (npm emits 2 spaces; respect whatever formatter the project uses
/// so untouched lines stay byte-identical in diffs). Defaults to 2 spaces.
pub(crate) fn detect_indent(text: &str) -> String {
    for line in text.lines() {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if !trimmed.is_empty() && trimmed.len() < line.len() {
            return line[..line.len() - trimmed.len()].to_string();
        }
    }
    "  ".to_string()
}

/// Pretty-print JSON with `indent` + a trailing newline (the shape npm and
/// composer themselves emit), so untouched keys stay byte-identical and a
/// later `npm install` / `composer update` produces no format-only churn.
pub(crate) fn serialize_json(value: &Value, indent: &str) -> std::io::Result<Vec<u8>> {
    use serde::Serialize;
    let mut out = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
    let mut ser = serde_json::Serializer::with_formatter(&mut out, formatter);
    value.serialize(&mut ser).map_err(std::io::Error::other)?;
    out.push(b'\n');
    Ok(out)
}

/// Parse a JSON manifest, reading past a leading UTF-8 BOM the way npm,
/// Node and yarn berry (`Manifest.loadFromText`'s `stripBOM`) all do —
/// serde_json rejects one.
pub(crate) fn parse_json_manifest(bytes: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice(strip_bom_bytes(bytes))
}

/// [`parse_json_manifest`] for text already decoded as UTF-8.
pub(crate) fn parse_json_text(text: &str) -> serde_json::Result<Value> {
    serde_json::from_str(strip_bom(text))
}

/// `<dir>/package.json`, read past a leading BOM as node, npm, pnpm and
/// yarn read the manifest of a package directory ([`parse_json_text`]).
/// `None` when the file is missing, is not a regular file, is not UTF-8
/// or is not JSON. Blocking.
pub(crate) fn read_package_json(dir: &Path) -> Option<Value> {
    let text = crate::utils::fs::read_regular_to_string_sync(&dir.join("package.json")).ok()?;
    parse_json_text(&text).ok()
}

/// The byte layout a re-serialized JSON manifest keeps from the text it
/// replaces, so a vendor edit and its revert change nothing but the edited
/// keys: the leading UTF-8 BOM, the indent unit ([`detect_indent`]), the
/// line terminator, and whatever trails the closing brace (the
/// trailing-newline shape, verbatim).
///
/// The terminator is CRLF for a CRLF file — yarn berry writes a
/// `package.json` it creates or first pretty-prints with `os.EOL`, so every
/// Windows project carries one — LF for an LF or single-line file, and, for
/// a file mixing both, the majority terminator yarn itself would rewrite it
/// with ([`majority_terminator`]; the forward vendor paths refuse such a
/// file before this runs, so only a revert reaches that arm).
pub(crate) struct JsonLayout {
    bom: &'static str,
    indent: String,
    eol: &'static str,
    trailer: String,
}

impl JsonLayout {
    /// The layout of `text` (a manifest's current contents).
    pub(crate) fn of(text: &str) -> Self {
        use crate::utils::line_endings::{majority_terminator, LineEndings};
        let (bom, body) = split_bom(text);
        let content = body.trim_end_matches([' ', '\t', '\r', '\n']);
        let eol = match LineEndings::of(body) {
            LineEndings::Crlf => "\r\n",
            LineEndings::Mixed => majority_terminator(body),
            LineEndings::Lf | LineEndings::None => "\n",
        };
        Self {
            bom,
            indent: detect_indent(body),
            eol,
            trailer: body[content.len()..].to_string(),
        }
    }

    /// `value` pretty-printed ([`serialize_json`]) in this layout.
    pub(crate) fn render(&self, value: &Value) -> std::io::Result<Vec<u8>> {
        let mut pretty = serialize_json(value, &self.indent)?;
        // serialize_json's own trailing newline gives way to the trailer.
        pretty.pop();
        let pretty = String::from_utf8(pretty).map_err(std::io::Error::other)?;
        let mut out = String::with_capacity(pretty.len() + self.trailer.len() + 3);
        out.push_str(self.bom);
        // serde_json escapes every newline INSIDE a string value, so each
        // `\n` it emits is a line break of the layout.
        if self.eol == "\n" {
            out.push_str(&pretty);
        } else {
            out.push_str(&pretty.replace('\n', self.eol));
        }
        out.push_str(&self.trailer);
        Ok(out.into_bytes())
    }
}

/// Serialize `(name, bytes, unix mode)` entries — in the given order — into
/// a deterministic zip: a fixed DOS timestamp (1980-01-01 00:00:00), a
/// fixed deflate level and a fixed "made by" host (Unix — the zip crate
/// otherwise stamps DOS on a Windows build, which also tells readers to
/// ignore the unix modes it carries), so rebuilding the same content always
/// yields identical bytes on every platform (churn-free commits, stable
/// checksums).
#[cfg(test)]
pub(crate) fn write_zip_entries(entries: &[(String, Vec<u8>, u32)]) -> Result<Vec<u8>, String> {
    use std::io::Write as _;

    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes, mode) in entries {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(6))
            .last_modified_time(zip::DateTime::default())
            .system(zip::System::Unix)
            .unix_permissions(*mode);
        writer
            .start_file(name, options)
            .map_err(|e| format!("zip start {name}: {e}"))?;
        writer
            .write_all(bytes)
            .map_err(|e| format!("zip write {name}: {e}"))?;
    }
    let cursor = writer.finish().map_err(|e| format!("zip finish: {e}"))?;
    Ok(cursor.into_inner())
}

const MAX_ZIP_ARTIFACT_BYTES: u64 = crate::patch::archive_limits::MAX_ON_DISK_BYTES;

pub(crate) async fn read_zip_artifact(archive_path: &Path) -> Option<Vec<u8>> {
    read_zip_artifact_capped(archive_path, MAX_ZIP_ARTIFACT_BYTES).await
}

async fn read_zip_artifact_capped(archive_path: &Path, cap: u64) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let path = archive_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let (mut file, metadata) = open_regular_file_sync(&path).ok()?;
        if metadata.len() > cap {
            return None;
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.read_to_end(&mut bytes).ok()?;
        Some(bytes)
    })
    .await
    .ok()
    .flatten()
}

/// Use the same member rules for a pre-staged result as for a fresh
/// download or a committed copy. In particular, the JVM reads UTF-8
/// names regardless of the ZIP encoding flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ZipKind {
    Jar,
    Nupkg,
    Wheel,
}

impl ZipKind {
    pub(crate) fn matches_after_hashes(
        self,
        bytes: &[u8],
        files: &HashMap<String, PatchFileInfo>,
    ) -> bool {
        match self {
            Self::Jar => {
                let Ok(mut jar) = crate::patch::jar_members::Jar::of_bytes(bytes) else {
                    return false;
                };
                files.iter().all(|(name, info)| {
                    let name = normalize_file_path(name);
                    is_safe_relative_subpath(name)
                        && matches!(jar.member_git_sha256(name), Ok(Some(hash)) if hash == info.after_hash)
                })
            }
            Self::Nupkg | Self::Wheel => zip_bytes_match_after_hashes(bytes, files),
        }
    }
}

/// True when the committed package zip — its
/// bytes read once through [`read_zip_artifact`] — has every patched file
/// already hashing to its `afterHash` (the zip twin of
/// [`copy_matches_after_hashes`], reading the archive's entries).
/// Stream each decompressed member through the shared Git hash reader, so
/// verification's working memory does not grow with the inflated file size.
pub(crate) fn zip_bytes_match_after_hashes(
    bytes: &[u8],
    files: &HashMap<String, PatchFileInfo>,
) -> bool {
    use crate::hash::git_sha256::compute_git_sha256_from_std_reader;
    let Ok(mut archive) = crate::utils::zip_entry::package_archive(std::io::Cursor::new(bytes))
    else {
        return false;
    };
    for (file_name, info) in files {
        let normalized = normalize_file_path(file_name);
        // SECURITY: never look up a key that escapes the package dir — treat
        // it as out-of-sync (the full pipeline would refuse it anyway).
        if !is_safe_relative_subpath(normalized) {
            return false;
        }
        // A decoded CP437 alias must not satisfy a different manifest key.
        let Ok(entry) = crate::utils::zip_entry::by_exact_name(&mut archive, normalized) else {
            return false;
        };
        if !compute_git_sha256_from_std_reader(entry.size(), entry)
            .is_ok_and(|hash| hash == info.after_hash)
        {
            return false;
        }
    }
    true
}

// ── staged materialisation (cargo / composer / gem / golang) ────────────────

/// A swap sibling for a copy dir: `<parent>/<leaf><suffix>`. Same directory
/// as the copy → every swap step is a real rename, never a cross-device copy.
/// The suffixes can never collide with a copy dir: every backend creates
/// exactly one validated `<name>-<version>` / `<module>@<version>` leaf per
/// uuid dir, and no version token ends in `.socket-stage` / `.socket-old`.
pub(crate) fn swap_sibling_for(copy_dir: &Path, suffix: &str) -> std::path::PathBuf {
    let name = copy_dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "copy".to_string());
    match copy_dir.parent() {
        Some(parent) => parent.join(format!("{name}{suffix}")),
        None => copy_dir.join(suffix),
    }
}

/// The staging sibling for a copy dir: `<copy>.socket-stage`. (Re)builds are
/// materialised here and swapped into place only on success, so a failure
/// can never destroy a pre-existing (possibly live-wired) copy.
pub(crate) fn stage_dir_for(copy_dir: &Path) -> std::path::PathBuf {
    swap_sibling_for(copy_dir, ".socket-stage")
}

/// The backup sibling the old copy is parked at mid-swap: `<copy>.socket-old`.
pub(crate) fn backup_dir_for(copy_dir: &Path) -> std::path::PathBuf {
    swap_sibling_for(copy_dir, ".socket-old")
}

/// Remove a failed stage, optionally unwind a fresh UUID directory, and prune
/// empty parents. Existing wired copies must survive failed rebuilds.
pub(crate) async fn cleanup_failed_stage(stage: &Path, uuid_dir: &Path, unwind_uuid_dir: bool) {
    let _ = remove_tree(stage).await;
    if unwind_uuid_dir {
        let _ = remove_tree(uuid_dir).await;
    }
    prune_empty_vendor_levels(uuid_dir).await;
}

/// Swap a fully-built stage into place without a destructive window: park the
/// old copy (if any) at `<copy>.socket-old` with a same-dir rename, rename the
/// stage over the now-vacant copy path, and only then delete the backup. Every
/// step is a single atomic rename — unlike a remove-then-rename swap (where a
/// partial `remove_dir_all`, realistic under Windows file locks, strands a
/// half-deleted copy) no step can leave less recoverable state than it started
/// with. If the stage rename fails the backup is renamed straight back; should
/// even that restore fail (an external process racing the uuid dir), the old
/// copy still exists intact at `<copy>.socket-old` instead of being destroyed.
pub(crate) async fn swap_stage_into_place(stage: &Path, copy_dir: &Path) -> std::io::Result<()> {
    let backup = backup_dir_for(copy_dir);
    // A stale backup (crash mid-swap on an earlier run) would make the
    // park rename fail; `remove_tree` is a no-op when it is absent.
    remove_tree(&backup).await?;
    let had_old = match tokio::fs::rename(copy_dir, &backup).await {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    match tokio::fs::rename(stage, copy_dir).await {
        Ok(()) => {
            crate::utils::durability::moved(stage, copy_dir);
            if had_old {
                let _ = remove_tree(&backup).await;
            }
            Ok(())
        }
        Err(e) => {
            if had_old {
                let _ = tokio::fs::rename(&backup, copy_dir).await;
            }
            Err(e)
        }
    }
}

/// Best-effort removal of an EMPTY `<uuid>/` dir plus the empty
/// `.socket/vendor/<eco>/` and `.socket/vendor/` levels a vendor run may have
/// created (or a revert may have emptied), so neither a hard failure nor the
/// reversal of the last entry of an ecosystem leaves a husk for the user to
/// commit. The climb is the shared
/// [`prune_empty_dirs`](crate::utils::socket_dir::prune_empty_dirs):
/// non-recursive, so live copies, markers, the ledger and other entries'
/// vendor dirs always survive, and a uuid level already unwound wholesale
/// (`remove_tree` before the prune) still lets its parents go. `uuid_dir` is
/// `<project>/.socket/vendor/<eco>/<uuid>`, so the stop dir — never removed —
/// is three levels up: `.socket/` itself, which the apply lock guard owns.
pub(crate) async fn prune_empty_vendor_levels(uuid_dir: &Path) {
    let Some(socket_dir) = uuid_dir.ancestors().nth(3) else {
        return;
    };
    crate::utils::socket_dir::prune_empty_dirs(uuid_dir, socket_dir).await;
}

/// True when any of `files` (root-relative wiring files a backend authored)
/// still names `uuid_dir_rel`: the package manager can still be routed at
/// the vendored artifact even though no wiring record could restore the
/// fragment. This is the drift-keep gate of the whole-file backends
/// (composer / maven / nuget). Unlike the lock backends, their drift
/// classification is not liveness-aware — a converged file (our block
/// already gone, a regenerated pom) reads as `vendor_lock_entry_drifted`
/// too — so gating the keep on the drift warning alone would keep the
/// artifact and ledger entry forever (the LIVENESS CONTRACT on
/// [`RevertOutcome::drift_skipped`]). A live reference is the one thing a
/// converged file never carries, so keeping exactly while one exists is
/// both safe (nothing a file still routes at is deleted) and live (the
/// user can always undo the drift). A file that cannot be read (absent,
/// unreadable, not a regular file) references nothing.
///
/// Every spelling a file may give the path counts, in any case
/// ([`PathNeedle::keep`]): an older composer.lock's `\/`-escaped slashes, a
/// Windows backslashed path, `\u` / XML-entity escapes. A plain text match
/// misses those and would delete an artifact the lock still installs from.
pub(crate) async fn any_live_file_references(
    root: &Path,
    files: &[&str],
    uuid_dir_rel: &str,
) -> bool {
    first_file_naming(root, files.iter().copied(), &PathNeedle::keep(uuid_dir_rel))
        .await
        .is_some()
}

/// The first of `files` (root-relative) that is a readable regular file
/// naming `needle` in any of its spellings. An absent or unreadable file
/// names nothing: callers that must fail closed on an unreadable file read
/// it themselves.
pub(crate) async fn first_file_naming<'a>(
    root: &Path,
    files: impl IntoIterator<Item = &'a str>,
    needle: &PathNeedle,
) -> Option<&'a str> {
    for file in files {
        if read_regular_to_string(&root.join(file))
            .await
            .is_ok_and(|live| needle.found_in(&live))
        {
            return Some(file);
        }
    }
    None
}

/// The needle a REFUSAL whose miss is safe searches project files with for
/// `rel` (lifting another refusal, a report): every escape and separator
/// spelling, but ASCII case folded only where the project's file system
/// folds it (probed on its `.socket/` dir). Any check whose miss lets an
/// artifact be deleted uses the broad [`PathNeedle::keep`] instead: a
/// committed file is installed on case-folding disks too.
pub(crate) async fn refusal_needle(project_root: &Path, rel: &str) -> PathNeedle {
    let folds =
        crate::utils::fs::folds_case(&project_root.join(crate::constants::SOCKET_DIR)).await;
    PathNeedle::new(rel, folds)
}

/// The repair remedy for wiring an earlier socket-patch vendoring left in a
/// stale or foreign shape. `vendor --revert` takes no package argument, so
/// the remedy names its whole-project reach instead of implying a
/// per-package form that does not exist (B80).
///
/// `socket-patch rollback <purl>` reverts one entry through the same
/// per-entry revert, but it is not a drop-in "then vendor again": without
/// `--preserve-state` it also deletes the artifact, the ledger record and
/// the purl's manifest entry, so the following `vendor` has nothing left to
/// vendor (the user would have to `get` the patch again); with
/// `--preserve-state` it keeps a ledger entry whose wiring records are spent,
/// and re-vendoring over that from a stale-shape lock (gem CHECKSUMS,
/// Poetry/PDM/Pipenv sources) is not covered by any test. Until that path is
/// proven, the remedy stays the whole-project revert, which keeps the
/// manifest and re-vendors every package from it.
pub(crate) const REVERT_ALL_AND_REVENDOR: &str = "run `socket-patch vendor --revert` (it reverts \
     EVERY vendored package in the project, not just this one), then vendor again";

// ── pre-write guards shared by the pypi lock flavors ────────────────────────

/// Refuse when any of `files` (root-relative) is itself a symbolic link,
/// with the one symlink refusal every mode uses
/// ([`crate::hosted::engine::symlink_refusal`]: hosted rewrites, the
/// vendored group commit, and each backend's own pre-write check). Every
/// lock writer stages a replacement next to the path and renames over it,
/// which REPLACES the link with a detached regular file: the shared target
/// the link points at stays unpatched (git shows a 120000→100644
/// typechange), and `revert` restores bytes but never the link. Both wire
/// and revert check before any write — the package managers themselves
/// write THROUGH a linked lock.
pub(crate) async fn refuse_symlinked(
    root: &Path,
    files: &[&str],
) -> Result<(), (&'static str, String)> {
    match first_symlink(root, files.iter().copied()).await {
        Some(file) => Err(symlink_refusal(file)),
        None => Ok(()),
    }
}

/// [`crate::hosted::engine::symlink_refusal`] as a vendored backend's
/// `(code, detail)` failure.
pub(crate) fn symlink_refusal(file: &str) -> (&'static str, String) {
    (
        crate::hosted::engine::SYMLINK_REFUSAL,
        crate::hosted::engine::symlink_refusal(file).message,
    )
}

/// Refuse (with the flavor's stable `code`) when `file` (root-relative) no
/// longer holds the `snapshot` the wiring plan was computed from. The lock
/// flavors deliberately snapshot their files in the pre-flight (so refusals
/// leave the tree byte-untouched) and only write after the wheel build — a
/// `poetry lock` / `pdm lock` / editor save landing in between would
/// otherwise be silently overwritten with stale snapshot-derived text and
/// recorded as the entry's `original`. A file that has been REMOVED since
/// the snapshot is refused the same way: the stage-and-rename write would
/// otherwise recreate it from snapshot-derived text and record it as wired.
/// Any other re-read failure is left to the write that follows — a
/// directory squatting on the path fails the rename with the flavor's own
/// write-failed code.
pub(crate) async fn ensure_unchanged(
    root: &Path,
    file: &str,
    snapshot: &str,
    code: &'static str,
) -> Result<(), (&'static str, String)> {
    match read_regular_to_string(&root.join(file)).await {
        Ok(live) if live != snapshot => Err((
            code,
            format!("{file} changed during vendoring; re-run to vendor against the new contents"),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err((
            code,
            format!(
                "{file} changed during vendoring (it no longer exists); re-run to vendor against the new contents"
            ),
        )),
        _ => Ok(()),
    }
}

/// Shared helper the vendor backends (and `go_redirect`) delegate to: true
/// when the copy exists and every patched file in it already hashes to its
/// `afterHash`.
pub(crate) async fn copy_matches_after_hashes(
    copy_dir: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> bool {
    if tokio::fs::metadata(copy_dir).await.is_err() {
        return false;
    }
    for (file_name, info) in files {
        let normalized = normalize_file_path(file_name);
        // SECURITY: never hash through a manifest key that escapes the copy
        // dir — fail the sync check instead (the full pipeline would refuse
        // the key anyway).
        if !is_safe_relative_subpath(normalized) {
            return false;
        }
        match compute_file_git_sha256(&copy_dir.join(normalized)).await {
            Ok(h) if h == info.after_hash => {}
            _ => return false,
        }
    }
    true
}

/// Whole-tree inventory of a dir-shaped vendored copy (`subject` names it,
/// `name@version`): the only whole-artifact drift/tamper anchor
/// verify/VEX/repair have for it. Fail-soft: an uninventoriable copy
/// (symlink, non-UTF-8 name, a tree past the inventory's file cap) vendors
/// like a pre-inventory entry, with the gap surfaced here and again at
/// repair time.
pub(crate) async fn inventory_or_warn(
    copy_dir: &Path,
    subject: &str,
    warnings: &mut Vec<VendorWarning>,
) -> Option<std::collections::BTreeMap<String, String>> {
    match super::verify::compute_dir_inventory(copy_dir).await {
        Ok(inv) => Some(inv),
        Err(detail) => {
            warnings.push(VendorWarning::new(
                "vendor_inventory_unrecorded",
                format!(
                    "could not inventory the vendored copy for {subject} ({detail}); \
                     drift in its unpatched files will not be detectable"
                ),
            ));
            None
        }
    }
}

/// Shared [`WiringRecord`] constructor for the lock-splicing backends:
/// `original`/`new` are verbatim text fragments of `file`.
pub(crate) fn record(
    file: &str,
    kind: &str,
    action: WiringAction,
    key: &str,
    original: Option<String>,
    new: String,
) -> WiringRecord {
    WiringRecord {
        file: file.to_string(),
        kind: kind.to_string(),
        action,
        key: Some(key.to_string()),
        original: original.map(Value::String),
        new: Some(Value::String(new)),
    }
}

/// `key` looked up through any table-like TOML item (standard or inline
/// table).
pub(crate) fn item_get<'a>(item: &'a Item, key: &str) -> Option<&'a Item> {
    item.as_table_like().and_then(|t| t.get(key))
}

/// Leading PEP 508 distribution name of a dependency spec.
pub(crate) fn pep508_name(spec: &str) -> &str {
    let s = spec.trim_start();
    let end = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    &s[..end]
}

/// Whether a dependency spec is a PEP 508 direct reference
/// (`name[extras] @ <url>`: an `https://` / `file://` archive, a
/// `git+…` checkout, …) rather than a registry requirement. Such a
/// declaration is the user's own source choice, which neither writer may
/// overwrite (#767).
pub(crate) fn is_pep508_direct_reference(spec: &str) -> bool {
    let spec = spec.trim_start();
    let name = pep508_name(spec);
    if name.is_empty() {
        return false;
    }
    let mut rest = spec[name.len()..].trim_start();
    if rest.starts_with('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        rest = rest[end + 1..].trim_start();
    }
    rest.starts_with('@')
}

/// The lock's `[[package]]` tables whose `name` canonicalizes (PEP 503) to
/// `canon_name` — the poetry/pdm target-guard probe (uv records names
/// pre-canonicalized and counts them directly instead).
pub(crate) fn lock_units_named<'a>(lock: &'a DocumentMut, canon_name: &str) -> Vec<&'a Table> {
    lock.get("package")
        .and_then(Item::as_array_of_tables)
        .map(|pkgs| {
            pkgs.iter()
                .filter(|t| {
                    t.get("name")
                        .and_then(Item::as_str)
                        .map(canonicalize_pypi_name)
                        .as_deref()
                        == Some(canon_name)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The pyproject table a PEP 508 dependency string is declared in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeclTable {
    /// `[project] dependencies`.
    Project,
    /// A `[project.optional-dependencies]` extra.
    Optional,
    /// A PEP 735 `[dependency-groups]` group.
    Group,
    /// A Hatch environment's `dependencies` / `extra-dependencies`
    /// (`utils::hatch::dependency_specs`).
    Env,
}

/// Every PEP 508 string of `doc`'s PEP 621 / PEP 735 declaration tables, in
/// document order: `[project] dependencies`, then each
/// `[project.optional-dependencies]` extra, then each `[dependency-groups]`
/// group. Non-string members (a PEP 735 `{include-group = …}`) and
/// non-array groups are skipped. The one walk the uv / pdm / poetry
/// classifiers, the uv metadata rewriter, the Hatch planner and lockfile
/// discovery share; each applies its own name rule to the strings.
pub(crate) fn pyproject_dependency_specs(doc: &DocumentMut) -> Vec<(DeclTable, &str)> {
    fn strings(item: Option<&Item>) -> impl Iterator<Item = &str> {
        item.and_then(Item::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml_edit::Value::as_str)
    }
    fn groups(item: Option<&Item>) -> impl Iterator<Item = (&str, &Item)> {
        item.and_then(Item::as_table_like)
            .into_iter()
            .flat_map(|table| table.iter())
    }
    let project = doc.get("project");
    let mut specs: Vec<(DeclTable, &str)> = strings(project.and_then(|p| p.get("dependencies")))
        .map(|s| (DeclTable::Project, s))
        .collect();
    for (_, group) in groups(project.and_then(|p| p.get("optional-dependencies"))) {
        specs.extend(strings(Some(group)).map(|s| (DeclTable::Optional, s)));
    }
    for (_, group) in groups(doc.get("dependency-groups")) {
        specs.extend(strings(Some(group)).map(|s| (DeclTable::Group, s)));
    }
    specs
}

/// Collect the PEP 621 `[project] dependencies` / `optional-dependencies`
/// distribution names into `declared` — the pyproject surface shared by the
/// poetry/pdm/uv dep classifiers (each adds its tool-specific tables on top).
pub(crate) fn pep621_declared_names(doc: &DocumentMut, declared: &mut Vec<String>) {
    declared.extend(
        pyproject_dependency_specs(doc)
            .into_iter()
            .filter(|(table, _)| *table != DeclTable::Group)
            .map(|(_, spec)| pep508_name(spec).to_string()),
    );
}

/// Shared revert for the single-file, single-kind lock-splice backends
/// (poetry/pdm): restore the verbatim original fragment each wiring record
/// holds for `lock_file`. A fragment that no longer matches what we wrote is
/// left alone with a `vendor_lock_entry_drifted` warning — revert never
/// clobbers third-party edits.
pub(crate) async fn revert_lock_fragment_splice(
    entry: &VendorEntry,
    root: &Path,
    dry_run: bool,
    lock_file: &str,
    kind: &str,
    flavor: &str,
) -> RevertOutcome {
    revert_lock_fragment_splice_inner(entry, root, dry_run, lock_file, kind, flavor, false).await
}

/// [`revert_lock_fragment_splice`] for backends whose records are COUPLED
/// (poetry's legacy formats write the `[package.source]` table and the
/// `[metadata.files]` entry as two fragments): when any recorded fragment has
/// drifted, nothing is written — a half-restored lock (registry hashes with a
/// vendored source, or the reverse) is worse than the wired one. Records this
/// build does not recognize are skipped with a warning as usual and do not
/// hold the write.
pub(crate) async fn revert_lock_fragment_splice_atomic(
    entry: &VendorEntry,
    root: &Path,
    dry_run: bool,
    lock_file: &str,
    kind: &str,
    flavor: &str,
) -> RevertOutcome {
    revert_lock_fragment_splice_inner(entry, root, dry_run, lock_file, kind, flavor, true).await
}

async fn revert_lock_fragment_splice_inner(
    entry: &VendorEntry,
    root: &Path,
    dry_run: bool,
    lock_file: &str,
    kind: &str,
    flavor: &str,
    atomic: bool,
) -> RevertOutcome {
    let lock_path = root.join(lock_file);
    // Guarded read (`read_regular_to_string`: O_NONBLOCK + regular-file
    // check): a FIFO planted as the lock must fail this revert fast and
    // loudly, not wedge remove/rollback forever in an `open(2)` waiting for
    // a writer.
    let mut lock_text = match read_regular_to_string(&lock_path).await {
        Ok(t) => t,
        Err(e) => return RevertOutcome::failed(format!("cannot read {lock_file}: {e}")),
    };
    let live_text = lock_text.clone();
    let mut warnings: Vec<VendorWarning> = Vec::new();
    // Set once a fragment was actually spliced: a fully converged revert (a
    // second `vendor --revert`, a rollback after a relock) must not rewrite a
    // byte-identical lock (new inode + mtime, spurious "modified" in
    // editors and watchers).
    let mut changed = false;
    // Set when a recorded fragment is neither present nor already restored:
    // the only condition under which the atomic flavor must hold the write
    // (restoring the source table while its integrity entry stays patched, or
    // vice versa, would leave a lock Poetry cannot install). A record this
    // build does not understand (foreign file, unknown kind) is skipped with a
    // warning but must not veto restoring the fragments it does understand.
    let mut drifted = false;

    for rec in entry.wiring.iter().rev() {
        // SECURITY: `rec.file` comes verbatim from the committed, tamper-able
        // state.json. These backends only ever wrote their single lock file
        // (the per-flavor file allowlist); any other recorded path is skipped
        // fail-closed with a warning and is NEVER resolved against the
        // filesystem.
        if rec.file != lock_file {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "ignoring wiring record for unexpected file `{}` (only {lock_file} is \
                     {flavor}-owned)",
                    rec.file
                ),
            ));
            continue;
        }
        // Forward compatibility: a newer ledger's unknown kind degrades to a
        // warning (never guess at a fragment shape).
        if rec.kind != kind {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!("unknown {flavor} wiring kind {:?}; skipped", rec.kind),
            ));
            continue;
        }
        let new_text = rec.new.as_ref().and_then(Value::as_str);
        let original_text = rec.original.as_ref().and_then(Value::as_str);
        match super::toml_surgery::replace_fragment(&lock_text, new_text, original_text) {
            Some(t) => {
                if t != lock_text {
                    lock_text = t;
                    changed = true;
                }
            }
            None => {
                // ALREADY CONVERGED (the LIVENESS CONTRACT, vendor/mod.rs):
                // the lock already carries the recorded pre-vendor original
                // — an earlier partial revert or a relock regeneration
                // already restored the unit. Not drift: stay silent so the
                // drift-skip keep gate can converge instead of keeping the
                // artifact dir and ledger entry forever.
                if original_text.is_some_and(|orig| lock_text.contains(orig)) {
                    continue;
                }
                drifted = true;
                warnings.push(VendorWarning::new(
                    "vendor_lock_entry_drifted",
                    format!(
                        "{lock_file} fragment for {} changed since vendoring; left untouched",
                        rec.key_label()
                    ),
                ));
            }
        }
    }

    if changed && (!atomic || !drifted) {
        // The fragments come from the committed ledger and are spliced in
        // by text: before anything is written (and on a dry run, so the
        // preview says what the wet run would), the restore may only have
        // touched the vendored package's own entries.
        let refusal = match super::pypi_lock::entry_package(entry) {
            None => Some("the ledger entry names no PyPI release".to_string()),
            Some(name) => super::pypi_lock::confinement_refusal(&live_text, &lock_text, &name),
        };
        if let Some(why) = refusal {
            return super::pypi_lock::unconfined(entry, lock_file, &why);
        }
    }
    if changed && !dry_run && (!atomic || !drifted) {
        // Mode-preserving: the lock is a user-owned file we merely edit, so
        // the swapped-in inode must keep its permission bits rather than
        // reset them to umask defaults.
        if let Err(e) = atomic_write_bytes_preserving_mode(&lock_path, lock_text.as_bytes()).await {
            return RevertOutcome {
                kept_artifact: false,
                success: false,
                warnings,
                error: Some(format!("cannot write {lock_file}: {e}")),
            };
        }
    }
    RevertOutcome {
        kept_artifact: false,
        success: true,
        warnings,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::hash::git_sha256::compute_git_sha256_from_bytes;

    /// #2615: one leading BOM is encoding, as for node and npm; whatever
    /// else a strict JSON parser refuses is no manifest.
    #[test]
    fn read_package_json_skips_one_bom_and_nothing_else() {
        let tmp = tempfile::tempdir().unwrap();
        let read = |text: &str| {
            std::fs::write(tmp.path().join("package.json"), text).unwrap();
            read_package_json(tmp.path())
        };
        let manifest = serde_json::json!({"name": "x", "version": "1.0.0"});
        let text = manifest.to_string();
        assert_eq!(read(&text), Some(manifest.clone()));
        assert_eq!(read(&format!("\u{feff}{text}")), Some(manifest));
        assert_eq!(read(&format!("\u{feff}\u{feff}{text}")), None);
        assert_eq!(read(&format!("// a comment\n{text}")), None);
        assert_eq!(read(""), None);
        assert_eq!(read_package_json(&tmp.path().join("missing")), None);
    }

    /// #2287: a refusal quotes lock text (a Cargo source, a yarn lock key,
    /// a registry URL), and lands on the terminal, in CI logs and in the
    /// `--json` events. Whoever builds one gets its URLs redacted, as a
    /// [`VendorWarning`] does.
    #[test]
    fn a_refusal_never_quotes_a_credential() {
        for (quoted, shown) in [
            (
                "git+https://x-access-token:ghp_S3CRET@github.com/acme/cfg-if.git?rev=0123456#0123456789abcdef",
                "git+https://<redacted>@github.com/acme/cfg-if.git?rev=0123456#0123456789abcdef",
            ),
            (
                "registry+https://bot:S3CRET@cargo.corp.example/index",
                "registry+https://<redacted>@cargo.corp.example/index",
            ),
            (
                "sparse+https://cargo.corp.example/index/?token=S3CRET",
                "sparse+https://cargo.corp.example/index/?token=<redacted>",
            ),
        ] {
            let VendorOutcome::Refused { code, detail } = refused(
                "vendor_source_unsupported",
                format!("cfg-if@1.0.4 resolves from {quoted}; server patches require the crates.io package"),
            ) else {
                panic!("refused() builds a refusal");
            };
            assert_eq!(code, "vendor_source_unsupported");
            assert_eq!(
                detail,
                format!("cfg-if@1.0.4 resolves from {shown}; server patches require the crates.io package")
            );
        }
        // Text without a credential is carried as it was written.
        let VendorOutcome::Refused { detail, .. } =
            refused("x", "see https://docs.socket.dev/patch for more")
        else {
            panic!("refused() builds a refusal");
        };
        assert_eq!(detail, "see https://docs.socket.dev/patch for more");
    }

    /// A manifest re-rendered in its own layout is byte-identical to itself
    /// whenever it is in the canonical pretty shape (what yarn / npm write):
    /// indent, CRLF vs LF, BOM and the trailing-newline shape all carry.
    #[test]
    fn json_layout_round_trips_canonical_manifests_in_every_shape() {
        let lf = "{\n  \"name\": \"a\",\n  \"dependencies\": {\n    \"x\": \"1\"\n  }\n}\n";
        let shapes = [
            lf.to_string(),
            lf.replace('\n', "\r\n"),
            format!("\u{feff}{lf}"),
            format!("\u{feff}{}", lf.replace('\n', "\r\n")),
            lf.trim_end().to_string(),
            lf.trim_end().replace('\n', "\r\n"),
            format!("{lf}\n"),
            lf.replace("  ", "\t"),
            lf.replace("  ", "    ").replace('\n', "\r\n"),
        ];
        for text in shapes {
            let value = parse_json_manifest(text.as_bytes()).unwrap();
            let out = JsonLayout::of(&text).render(&value).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), text, "{text:?}");
        }
    }

    /// An edit lands in the file's layout; a single-line file becomes a
    /// pretty LF one (no line ending to inherit, and none from the OS); a
    /// mixed file takes the ending yarn would rewrite it with (majority,
    /// ties LF); a newline inside a string value stays escaped.
    #[test]
    fn json_layout_renders_edits_in_the_file_layout() {
        let render = |text: &str, value: serde_json::Value| {
            String::from_utf8(JsonLayout::of(text).render(&value).unwrap()).unwrap()
        };
        let value = serde_json::json!({ "a": "x\ny", "b": 1 });
        assert_eq!(
            render("\u{feff}{\r\n  \"a\": 0\r\n}\r\n", value.clone()),
            "\u{feff}{\r\n  \"a\": \"x\\ny\",\r\n  \"b\": 1\r\n}\r\n"
        );
        assert_eq!(
            render("{\"a\":0}", value.clone()),
            "{\n  \"a\": \"x\\ny\",\n  \"b\": 1\n}"
        );
        assert_eq!(
            render("{\r\n  \"a\": 0,\r\n  \"c\": 2\n}\r\n", value.clone()),
            "{\r\n  \"a\": \"x\\ny\",\r\n  \"b\": 1\r\n}\r\n",
            "majority CRLF"
        );
        assert_eq!(
            render("{\r\n  \"a\": 0\n}", value),
            "{\n  \"a\": \"x\\ny\",\n  \"b\": 1\n}",
            "a tie is LF"
        );
    }

    #[test]
    fn parse_json_manifest_reads_past_one_bom_only() {
        assert_eq!(
            parse_json_manifest(b"\xef\xbb\xbf{\"a\":1}").unwrap(),
            serde_json::json!({ "a": 1 })
        );
        assert!(parse_json_manifest(b"\xef\xbb\xbf\xef\xbb\xbf{}").is_err());
        assert!(parse_json_manifest(b"{} \xef\xbb\xbf").is_err());
    }

    /// `[project] dependencies` and every optional-dependencies extra, by
    /// PEP 508 name; groups, tool tables, non-array extras and non-string
    /// members are not PEP 621 declarations.
    #[test]
    fn pep621_declared_names_reads_dependencies_and_extras_only() {
        let doc: DocumentMut = "[project]\ndependencies = [\" Alpha >=1\", 3]\n\
                                [project.optional-dependencies]\nx = [\"beta[extra]; os_name == 'nt'\"]\n\
                                y = \"gamma\"\nz = [{ include = 1 }, \"delta\"]\n\
                                [dependency-groups]\nqa = [\"epsilon\"]\n\
                                [tool.uv]\ndev-dependencies = [\"zeta\"]\n"
            .parse()
            .unwrap();
        let mut declared = vec!["kept".to_string()];
        pep621_declared_names(&doc, &mut declared);
        assert_eq!(declared, ["kept", "Alpha", "beta", "delta"]);
        let mut none = Vec::new();
        pep621_declared_names(&"[tool.x]\ny = 1\n".parse().unwrap(), &mut none);
        assert!(none.is_empty());
    }

    /// An archive over the size cap reads as out-of-sync (`None`) without
    /// being read, and one within it is returned whole.
    #[tokio::test]
    async fn read_zip_artifact_gates_on_size_before_reading() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg.jar");
        tokio::fs::write(&path, b"0123456789").await.unwrap();
        assert!(read_zip_artifact_capped(&path, 9).await.is_none());
        assert_eq!(
            read_zip_artifact_capped(&path, 10).await.as_deref(),
            Some(&b"0123456789"[..])
        );
        assert!(
            read_zip_artifact_capped(&tmp.path().join("missing.jar"), 10)
                .await
                .is_none()
        );
    }

    /// A lock removed between the pre-flight snapshot and the write is a
    /// change too: refused before the write would recreate it.
    #[tokio::test]
    async fn ensure_unchanged_refuses_a_removed_file() {
        let tmp = tempfile::tempdir().unwrap();
        let err = ensure_unchanged(tmp.path(), "poetry.lock", "snapshot", "x_changed")
            .await
            .unwrap_err();
        assert_eq!(err.0, "x_changed");
        assert!(err.1.contains("changed during vendoring"), "{}", err.1);
        assert!(!tmp.path().join("poetry.lock").exists());

        tokio::fs::write(tmp.path().join("poetry.lock"), "snapshot")
            .await
            .unwrap();
        ensure_unchanged(tmp.path(), "poetry.lock", "snapshot", "x_changed")
            .await
            .unwrap();
    }

    /// The path-taking shape the maven / nuget probes compose out of
    /// [`read_zip_artifact`] + [`zip_bytes_match_after_hashes`]: one guarded,
    /// capped read, then the member-hash check.
    async fn zip_matches_after_hashes(
        archive_path: &Path,
        files: &HashMap<String, PatchFileInfo>,
    ) -> bool {
        match read_zip_artifact(archive_path).await {
            Some(bytes) => zip_bytes_match_after_hashes(&bytes, files),
            None => false,
        }
    }

    /// A one-entry `pkg.jar` (`lib/a.js` = `b"patched\n"`) written into `dir`,
    /// plus the files map whose `afterHash` matches it — the in-sync baseline
    /// each `zip_matches_after_hashes` case perturbs.
    fn in_sync_jar_fixture(
        dir: &Path,
    ) -> (std::path::PathBuf, HashMap<String, PatchFileInfo>, Vec<u8>) {
        let zip_bytes =
            write_zip_entries(&[("lib/a.js".to_string(), b"patched\n".to_vec(), 0o644)])
                .expect("fixture zip");
        let jar = dir.join("pkg.jar");
        std::fs::write(&jar, &zip_bytes).unwrap();
        let files = HashMap::from([(
            "lib/a.js".to_string(),
            PatchFileInfo {
                before_hash: "before".to_string(),
                after_hash: compute_git_sha256_from_bytes(b"patched\n"),
                mode: None,
            },
        )]);
        (jar, files, zip_bytes)
    }

    /// Control for the negative cases below: an archive whose every patched
    /// entry hashes to its `afterHash` reads as in-sync.
    #[tokio::test]
    async fn zip_matches_after_hashes_accepts_in_sync_archive() {
        let dir = tempfile::tempdir().unwrap();
        let (jar, files, _) = in_sync_jar_fixture(dir.path());
        assert!(
            zip_matches_after_hashes(&jar, &files).await,
            "an archive matching every afterHash must read as in-sync"
        );
    }

    #[tokio::test]
    async fn a_jar_uses_utf8_for_unflagged_members_before_and_after_prestaging() {
        use crate::patch::jar_members::testing::without_utf8_flag;
        use crate::utils::zip_entry::testing::named_with_unicode_path;
        use crate::vendor::prestage::{run, PrestageRecipe};
        let name = "café.class";
        let bytes = without_utf8_flag(named_with_unicode_path(name, name.as_bytes(), false));
        let files = HashMap::from([(
            name.to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: compute_git_sha256_from_bytes(b"notes"),
                mode: None,
            },
        )]);
        assert!(ZipKind::Jar.matches_after_hashes(&bytes, &files));
        assert!(!ZipKind::Nupkg.matches_after_hashes(&bytes, &files));
        let recipe = PrestageRecipe::verify_zip(ZipKind::Jar, &files);
        let (_, staged) = run(&recipe, bytes).await;
        assert_eq!(staged.zip_verdict(ZipKind::Jar, &files), Some(true));
        assert_eq!(staged.zip_verdict(ZipKind::Wheel, &files), None);
    }

    #[test]
    fn zip_matches_after_hashes_requires_the_manifest_name_bytes() {
        use crate::patch::jar_members::testing::rename_raw;

        // 0x82 decodes to é in CP437. Both archives have the right content,
        // but only the UTF-8 entry has the bytes in the manifest key.
        let name = "lib/é.js";
        let files = HashMap::from([(
            name.to_string(),
            PatchFileInfo {
                before_hash: "before".into(),
                after_hash: compute_git_sha256_from_bytes(b"patched"),
                mode: None,
            },
        )]);
        let deflated = |path: &str| {
            write_zip_entries(&[(path.to_string(), b"patched".to_vec(), 0o644)]).unwrap()
        };
        let utf8 = deflated(name);
        let cp437 = rename_raw(deflated("lib/e.js"), "lib/e.js", b"lib/\x82.js");
        assert!(zip_bytes_match_after_hashes(&utf8, &files));
        assert!(!zip_bytes_match_after_hashes(&cp437, &files));
    }

    #[test]
    fn zip_matches_after_hashes_handles_empty_and_multichunk_members() {
        let body: Vec<u8> = (0..20_003).map(|i| (i % 251) as u8).collect();
        let entries = [
            ("empty".to_string(), Vec::new(), 0o644),
            ("lib/data".to_string(), body, 0o644),
        ];
        let bytes = write_zip_entries(&entries).unwrap();
        let mut files: HashMap<_, _> = entries
            .iter()
            .map(|(name, content, _)| {
                (
                    name.clone(),
                    PatchFileInfo {
                        before_hash: "before".to_string(),
                        after_hash: compute_git_sha256_from_bytes(content),
                        mode: None,
                    },
                )
            })
            .collect();
        assert!(zip_bytes_match_after_hashes(&bytes, &files));
        files.get_mut("empty").unwrap().after_hash = "0".repeat(64);
        assert!(!zip_bytes_match_after_hashes(&bytes, &files));
    }

    #[test]
    fn zip_matches_after_hashes_rejects_incorrect_declared_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let (_, files, bytes) = in_sync_jar_fixture(dir.path());
        let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        for size in [7u32, 9] {
            let mut altered = bytes.clone();
            // Only the uncompressed size changes. The deflated payload,
            // CRC and afterHash still describe the original eight bytes.
            altered[22..26].copy_from_slice(&size.to_le_bytes());
            altered[central + 24..central + 28].copy_from_slice(&size.to_le_bytes());
            assert!(
                !zip_bytes_match_after_hashes(&altered, &files),
                "declared size {size} must agree with the streamed body"
            );
        }
    }

    /// Run alone under a memory profiler to check the verifier's working
    /// set. Build the fixture in chunks too, so it never allocates the
    /// inflated body. The member exceeds the extraction path's 64 MiB cap:
    /// comparison must accept it without introducing a new size limit.
    #[test]
    fn zip_matches_after_hashes_streams_large_entry() {
        use std::io::Write as _;

        const SIZE: usize = 64 * 1024 * 1024 + 1;
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file(
                "large.bin",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        let chunk = [0u8; 8192];
        for _ in 0..SIZE / chunk.len() {
            writer.write_all(&chunk).unwrap();
        }
        writer.write_all(&chunk[..SIZE % chunk.len()]).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        assert!(bytes.len() < 128 * 1024);
        let files = HashMap::from([(
            "large.bin".to_string(),
            PatchFileInfo {
                before_hash: "before".to_string(),
                // Python hashlib: sha256(b"blob 67108865\0" + 67108865 zero bytes).
                after_hash: "453f670092f0481b99614c8a1a5846335799943dd26f5375274e08fa5f12744f"
                    .to_string(),
                mode: None,
            },
        )]);
        assert!(zip_bytes_match_after_hashes(&bytes, &files));
    }

    /// Bytes that aren't a zip archive at all (a truncated or clobbered
    /// `.jar` / `.nupkg`) must read as out-of-sync, not error or panic.
    #[tokio::test]
    async fn zip_matches_after_hashes_rejects_non_zip_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let (jar, files, _) = in_sync_jar_fixture(dir.path());
        std::fs::write(&jar, b"not a zip archive").unwrap();
        assert!(
            !zip_matches_after_hashes(&jar, &files).await,
            "non-zip bytes must read as out-of-sync"
        );
    }

    /// SECURITY: a manifest key that escapes the package dir must read as
    /// out-of-sync BEFORE any lookup — even when the archive itself carries
    /// a literal `../evil.js` entry whose content hashes to the afterHash
    /// (so without the guard the probe would say in-sync).
    #[tokio::test]
    async fn zip_matches_after_hashes_rejects_escaping_manifest_key() {
        let dir = tempfile::tempdir().unwrap();
        let zip_bytes =
            write_zip_entries(&[("../evil.js".to_string(), b"patched\n".to_vec(), 0o644)])
                .expect("fixture zip");
        let jar = dir.path().join("pkg.jar");
        std::fs::write(&jar, &zip_bytes).unwrap();
        let files = HashMap::from([(
            "../evil.js".to_string(),
            PatchFileInfo {
                before_hash: "before".to_string(),
                after_hash: compute_git_sha256_from_bytes(b"patched\n"),
                mode: None,
            },
        )]);
        assert!(
            !zip_matches_after_hashes(&jar, &files).await,
            "a manifest key escaping the package dir must read as out-of-sync"
        );
    }

    /// A patched file the archive no longer contains must read as
    /// out-of-sync.
    #[tokio::test]
    async fn zip_matches_after_hashes_rejects_missing_entry() {
        let dir = tempfile::tempdir().unwrap();
        let (jar, _, _) = in_sync_jar_fixture(dir.path());
        let files = HashMap::from([(
            "lib/missing.js".to_string(),
            PatchFileInfo {
                before_hash: "before".to_string(),
                after_hash: compute_git_sha256_from_bytes(b"patched\n"),
                mode: None,
            },
        )]);
        assert!(
            !zip_matches_after_hashes(&jar, &files).await,
            "an entry absent from the archive must read as out-of-sync"
        );
    }

    /// A corrupted entry payload (deflate/CRC read error behind an intact
    /// central directory, so `by_name` still succeeds) must read as
    /// out-of-sync instead of erroring.
    #[tokio::test]
    async fn zip_matches_after_hashes_rejects_corrupt_entry_payload() {
        let dir = tempfile::tempdir().unwrap();
        let (jar, files, mut zip_bytes) = in_sync_jar_fixture(dir.path());
        // The byte just before the central-directory signature is the last
        // byte of the (sole) entry's deflate payload — ZipWriter over a
        // Cursor seeks back to patch the local header, so there is no data
        // descriptor in between. Flipping it corrupts the stream/CRC while
        // the central directory stays intact.
        let cd_offset = zip_bytes
            .windows(4)
            .position(|w| w == [0x50, 0x4b, 0x01, 0x02])
            .expect("central directory signature");
        zip_bytes[cd_offset - 1] ^= 0xff;
        std::fs::write(&jar, &zip_bytes).unwrap();
        assert!(
            !zip_matches_after_hashes(&jar, &files).await,
            "a corrupt entry payload must read as out-of-sync"
        );
    }

    /// An entry whose content no longer hashes to its `afterHash` must read
    /// as out-of-sync.
    #[tokio::test]
    async fn zip_matches_after_hashes_rejects_after_hash_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let (jar, _, _) = in_sync_jar_fixture(dir.path());
        let files = HashMap::from([(
            "lib/a.js".to_string(),
            PatchFileInfo {
                before_hash: "before".to_string(),
                after_hash: "0".repeat(64),
                mode: None,
            },
        )]);
        assert!(
            !zip_matches_after_hashes(&jar, &files).await,
            "a content-hash mismatch must read as out-of-sync"
        );
    }

    /// Control for the escape test below: a copy whose every patched file
    /// hashes to its `afterHash` reads as in-sync.
    #[tokio::test]
    async fn copy_matches_after_hashes_accepts_in_sync_copy() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("copy");
        std::fs::create_dir_all(copy.join("lib")).unwrap();
        std::fs::write(copy.join("lib/a.js"), b"patched\n").unwrap();
        let files = HashMap::from([(
            "lib/a.js".to_string(),
            PatchFileInfo {
                before_hash: "before".to_string(),
                after_hash: compute_git_sha256_from_bytes(b"patched\n"),
                mode: None,
            },
        )]);
        assert!(
            copy_matches_after_hashes(&copy, &files).await,
            "a copy matching every afterHash must read as in-sync"
        );
    }

    /// SECURITY: a manifest key that escapes the copy dir must read as
    /// out-of-sync BEFORE any hashing — even when a real file at the escaped
    /// location hashes to the afterHash (so without the guard the probe
    /// would resolve outside the copy dir and say in-sync).
    #[tokio::test]
    async fn copy_matches_after_hashes_refuses_escaping_key() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("copy");
        std::fs::create_dir_all(copy.join("lib")).unwrap();
        std::fs::write(copy.join("lib/a.js"), b"patched\n").unwrap();
        // A real, afterHash-matching file OUTSIDE the copy dir at the exact
        // spot `copy.join("../evil.js")` would resolve to.
        std::fs::write(dir.path().join("evil.js"), b"patched\n").unwrap();
        let files = HashMap::from([(
            "../evil.js".to_string(),
            PatchFileInfo {
                before_hash: "before".to_string(),
                after_hash: compute_git_sha256_from_bytes(b"patched\n"),
                mode: None,
            },
        )]);
        assert!(
            !copy_matches_after_hashes(&copy, &files).await,
            "a manifest key escaping the copy dir must read as out-of-sync"
        );
    }

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path =
            std::ffi::CString::new(path.as_os_str().as_bytes()).expect("fifo path has no NUL");
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(
            rc,
            0,
            "mkfifo(2) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    /// A FIFO planted at the committed archive path (`.jar` / `.nupkg`) must
    /// read as out-of-sync instead of wedging the maven/nuget in-sync probes
    /// — and with them every apply — forever in an `open(2)` that waits for
    /// a writer that never comes. Same `open_regular_file` guard class as
    /// the Cargo.lock / lock-splice twins.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_archive_fails_fast_in_zip_matches_after_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let jar = dir.path().join("pkg.jar");
        mkfifo(&jar);
        let files: HashMap<String, PatchFileInfo> = HashMap::from([(
            "lib/a.js".to_string(),
            PatchFileInfo {
                before_hash: "before".to_string(),
                after_hash: "after".to_string(),
                mode: None,
            },
        )]);

        // On timeout the open is wedged in a `spawn_blocking` thread that the
        // runtime waits for on shutdown; connect a writer to release it so
        // the test can FAIL instead of hanging the whole suite.
        let deadline = std::time::Duration::from_secs(5);
        let Ok(in_sync) =
            tokio::time::timeout(deadline, zip_matches_after_hashes(&jar, &files)).await
        else {
            let _ = std::fs::OpenOptions::new().write(true).open(&jar);
            panic!("zip_matches_after_hashes must fail fast on a FIFO archive");
        };
        assert!(!in_sync, "a FIFO archive must read as out-of-sync");
    }

    /// A FIFO planted as the lock file must fail the revert fast and loudly
    /// instead of wedging `remove` / rollback forever in an `open(2)` that
    /// waits for a writer that never comes.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lock_fails_fast_in_revert_lock_fragment_splice() {
        let dir = tempfile::tempdir().unwrap();
        mkfifo(&dir.path().join("poetry.lock"));

        let mut entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/six@1.16.0",
            "uuid": "u",
            "artifact": {"path": ".socket/vendor/pypi/u/x.whl"},
            "wiring": [],
        }))
        .unwrap();
        entry.wiring = vec![record(
            "poetry.lock",
            "poetry_lock_package",
            WiringAction::Rewritten,
            "six",
            Some("OLD-FRAGMENT".into()),
            "NEW-FRAGMENT".into(),
        )];

        // Same timeout-then-release shape as the archive test above.
        let deadline = std::time::Duration::from_secs(5);
        let Ok(outcome) = tokio::time::timeout(
            deadline,
            revert_lock_fragment_splice(
                &entry,
                dir.path(),
                false,
                "poetry.lock",
                "poetry_lock_package",
                "poetry",
            ),
        )
        .await
        else {
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .open(dir.path().join("poetry.lock"));
            panic!("revert_lock_fragment_splice must fail fast on a FIFO lock");
        };
        assert!(!outcome.success, "a FIFO lock must fail the revert");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("cannot read poetry.lock")),
            "{:?}",
            outcome.error
        );
    }

    /// LIVENESS CONTRACT (vendor/mod.rs): a fragment whose lock already
    /// carries the recorded pre-vendor original — a relock regenerated the
    /// unit, or an earlier partial revert restored it — is CONVERGED, not
    /// drifted: re-classifying it would make the pypi drift-keep gate
    /// retain the artifact dir and ledger entry forever, with remediation
    /// advice that can never be satisfied.
    #[tokio::test]
    async fn revert_lock_fragment_splice_converged_fragment_is_silent_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("poetry.lock");
        tokio::fs::write(&lock, "alpha\nOLD-FRAGMENT\nomega\n")
            .await
            .unwrap();

        let mut entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/six@1.16.0",
            "uuid": "u",
            "artifact": {"path": ".socket/vendor/pypi/u/x.whl"},
            "wiring": [],
        }))
        .unwrap();
        entry.wiring = vec![record(
            "poetry.lock",
            "poetry_lock_package",
            WiringAction::Rewritten,
            "six",
            Some("OLD-FRAGMENT".into()),
            "NEW-FRAGMENT".into(),
        )];
        #[cfg(unix)]
        let inode_before = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(&lock).unwrap().ino()
        };

        let outcome = revert_lock_fragment_splice(
            &entry,
            dir.path(),
            false,
            "poetry.lock",
            "poetry_lock_package",
            "poetry",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "converged fragments must not read as drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(&lock).await.unwrap(),
            "alpha\nOLD-FRAGMENT\nomega\n",
            "nothing to restore"
        );
        // A converged revert must not churn the file either: the atomic
        // writer would swap in a fresh inode (new mtime, spurious "modified"
        // in editors and watchers) for byte-identical content.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                std::fs::metadata(&lock).unwrap().ino(),
                inode_before,
                "a converged revert never rewrites the lock"
            );
        }
    }

    /// A lock whose `six` unit is wired, the fragment that wiring wrote,
    /// the one it replaced, and the lock with that back in place: the
    /// splice the write-reaching tests below revert. (The restore is only
    /// written when it changes nothing but the vendored package's entries.)
    const SPLICE_WIRED: &str = "[[package]]\nname = \"idna\"\nversion = \"3.7\"\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = \"wired\"\n";
    const SPLICE_NEW: &str = "name = \"six\"\nversion = \"1.16.0\"\nsource = \"wired\"\n";
    const SPLICE_ORIGINAL: &str = "name = \"six\"\nversion = \"1.16.0\"\n";
    const SPLICE_RESTORED: &str =
        "[[package]]\nname = \"idna\"\nversion = \"3.7\"\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n";

    /// The lock file is user-owned: reverting the splice must not reset its
    /// permission bits (see `atomic_write_bytes_preserving_mode`).
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_lock_fragment_splice_preserves_lock_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("poetry.lock");
        tokio::fs::write(&lock, SPLICE_WIRED).await.unwrap();
        let mut perms = std::fs::metadata(&lock).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&lock, perms).unwrap();

        let mut entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/six@1.16.0",
            "uuid": "u",
            "artifact": {"path": ".socket/vendor/pypi/u/x.whl"},
            "wiring": [],
        }))
        .unwrap();
        entry.wiring = vec![record(
            "poetry.lock",
            "poetry_lock_package",
            WiringAction::Rewritten,
            "six",
            Some(SPLICE_ORIGINAL.into()),
            SPLICE_NEW.into(),
        )];

        let outcome = revert_lock_fragment_splice(
            &entry,
            dir.path(),
            false,
            "poetry.lock",
            "poetry_lock_package",
            "poetry",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(&lock).await.unwrap(),
            SPLICE_RESTORED,
            "fragment restored"
        );
        let mode = std::fs::metadata(&lock).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "revert must preserve the lock file's permission bits"
        );
    }

    /// A lock file that opens as a regular file but isn't valid UTF-8 (a
    /// stray Latin-1 byte in a poetry.lock/pdm.lock) must fail the revert
    /// loudly with `cannot read <lock>` — and leave the bytes on disk
    /// untouched — rather than proceed on garbled text.
    #[tokio::test]
    async fn revert_lock_fragment_splice_fails_on_non_utf8_lock() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("poetry.lock");
        let lock_bytes: &[u8] = b"alpha\nNEW-FRAGMENT\n\xff\xfe\n";
        std::fs::write(&lock, lock_bytes).unwrap();

        let mut entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/six@1.16.0",
            "uuid": "u",
            "artifact": {"path": ".socket/vendor/pypi/u/x.whl"},
            "wiring": [],
        }))
        .unwrap();
        entry.wiring = vec![record(
            "poetry.lock",
            "poetry_lock_package",
            WiringAction::Rewritten,
            "six",
            Some("OLD-FRAGMENT".into()),
            "NEW-FRAGMENT".into(),
        )];

        let outcome = revert_lock_fragment_splice(
            &entry,
            dir.path(),
            false,
            "poetry.lock",
            "poetry_lock_package",
            "poetry",
        )
        .await;
        assert!(!outcome.success, "a non-UTF-8 lock must fail the revert");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("cannot read poetry.lock")),
            "{:?}",
            outcome.error
        );
        assert!(
            !outcome.kept_artifact,
            "kept_artifact is never set on failure"
        );
        assert_eq!(
            std::fs::read(&lock).unwrap(),
            lock_bytes,
            "a failed revert must leave the lock bytes untouched"
        );
    }

    /// When the final atomic write fails (read-only parent dir — the
    /// documented 'atomic write needs writable parent' class), the revert
    /// must fail with `cannot write <lock>`, keep `kept_artifact == false`
    /// (the mod.rs contract), and — the reason `revert_lock_fragment_splice_inner`
    /// hand-builds the write-failure outcome instead of calling
    /// `RevertOutcome::failed` — carry the drift
    /// warnings accumulated before the write into the failed outcome.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_lock_fragment_splice_write_failure_keeps_warnings() {
        use std::os::unix::fs::PermissionsExt;
        // root ignores permission bits, so the read-only dir wouldn't fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("poetry.lock");
        tokio::fs::write(&lock, SPLICE_WIRED).await.unwrap();

        let mut entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/six@1.16.0",
            "uuid": "u",
            "artifact": {"path": ".socket/vendor/pypi/u/x.whl"},
            "wiring": [],
        }))
        .unwrap();
        entry.wiring = vec![
            // Allowlist-skipped record: seeds a vendor_lock_entry_drifted
            // warning that must survive the failed write below.
            record(
                "other.lock",
                "poetry_lock_package",
                WiringAction::Rewritten,
                "six",
                Some("OLD".into()),
                "NEW".into(),
            ),
            record(
                "poetry.lock",
                "poetry_lock_package",
                WiringAction::Rewritten,
                "six",
                Some(SPLICE_ORIGINAL.into()),
                SPLICE_NEW.into(),
            ),
        ];

        // Read-only parent: the atomic write stages its temp file in the
        // parent dir, so the write fails EACCES while the lock itself stays
        // readable.
        let mut dir_perms = std::fs::metadata(dir.path()).unwrap().permissions();
        dir_perms.set_mode(0o555);
        std::fs::set_permissions(dir.path(), dir_perms).unwrap();

        let outcome = revert_lock_fragment_splice(
            &entry,
            dir.path(),
            false,
            "poetry.lock",
            "poetry_lock_package",
            "poetry",
        )
        .await;

        // Restore before asserting so tempdir cleanup succeeds even on a
        // failed assertion.
        let mut dir_perms = std::fs::metadata(dir.path()).unwrap().permissions();
        dir_perms.set_mode(0o755);
        std::fs::set_permissions(dir.path(), dir_perms).unwrap();

        assert!(!outcome.success, "a failed write must fail the revert");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("cannot write poetry.lock")),
            "{:?}",
            outcome.error
        );
        assert!(
            !outcome.kept_artifact,
            "kept_artifact is never set on failure"
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted" && w.detail.contains("other.lock")),
            "warnings accumulated before the failed write must survive it: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(&lock).await.unwrap(),
            SPLICE_WIRED,
            "a failed revert must leave the lock content untouched"
        );
    }
}
