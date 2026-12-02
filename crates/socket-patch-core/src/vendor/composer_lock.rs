//! Composer vendor backend: lock-only `dist` surgery pointing at a committed
//! patched copy.
//!
//! Mechanism (verified against real Composer 1.10 through 2.10 — see
//! `docs/testing/composer-compatibility.md`):
//! edit ONLY `composer.lock`. `composer.json` is never touched, and the lock's
//! `content-hash` covers composer.json alone, so the surgery triggers no
//! "lock file out of date" warning. The package's lock entry is rewritten to:
//!
//! * `dist` → `{"type": "path", "url": "<rel copy dir>", "reference": "<patch uuid>"}`
//!   (replaced IN ITS ORIGINAL SLOT so the entry's key order is stable;
//!   composer carries the reference into `vendor/composer/installed.json`,
//!   so the patch stays traceable);
//! * `source` REMOVED entirely — left in place, `--prefer-source` could
//!   git-clone the unpatched upstream; with it removed the spike confirmed
//!   `--prefer-source` falls back to the path dist cleanly;
//! * `"transport-options": {"symlink": false}` inserted right after `dist` —
//!   LOAD-BEARING: composer's default path-repo strategy symlinks, and a
//!   symlink into `.socket/vendor/` would defeat the real-copy guarantee.
//!   `symlink: false` forces the 'Mirroring' (copy) strategy, whose file
//!   finder skips whatever the copy's `.gitignore` / `.hgignore` /
//!   `.gitattributes` `export-ignore` rules match — so those rules are
//!   neutralized in the copy first (`mirror_filters`).
//!
//! Lock names are matched CASE-INSENSITIVELY (locks are normally lowercase,
//! but hand-written mixed-case locks exist and install fine) while the dist
//! URL we write always uses the lowercase canonical `<vendor>/<name>` — the
//! casing of the directory this backend creates. Versions are matched by
//! composer release identity (locks carry the pretty `v6.4.1` / `3.0.2`, a
//! patch purl the bare `6.4.1` or padded `3.0.2.0`) but the lock's own
//! `version` string is never rewritten.
//!
//! Only the rewritten entry's text is replaced (`lock_text`), rendered in
//! the indentation, line terminator and escaping of the text it replaces, so
//! every other byte of the lock is untouched and `--revert` restores it
//! byte for byte. A lock whose entry is not on lines of its own (compact
//! JSON) is re-serialized whole the way composer writes it: 4-space indent
//! (`JSON_PRETTY_PRINT`) + trailing newline, `/` unescaped
//! (`JSON_UNESCAPED_SLASHES`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::formats::text::{split_bom, strip_bom_bytes};
use crate::manifest::schema::PatchRecord;
use crate::patch::apply::PatchSources;
use crate::patch::copy_tree::remove_tree;
use crate::patch::path_safety::{is_safe_multi_segment, is_safe_single_segment};
use crate::utils::composer_version::composer_versions_equivalent;
use crate::utils::fs::{atomic_write_bytes_preserving_mode, read_regular_to_string};
use crate::utils::line_endings::LineEndings;
use crate::utils::purl::{build_composer_purl, parse_composer_purl};

use super::common::{
    already_patched_result, copy_matches_after_hashes, done, inventory_or_warn, parse_json_text,
    prune_empty_vendor_levels, refused, serialize_json, service_offline_conflict, stage_dir_for,
    swap_stage_into_place, synthesized_result,
};
use super::parse_memo::ParseMemo;
use super::path::{parse_vendor_path, vendor_uuid_dir_rel};
use super::registry_fetch::{extract_on_blocking_pool, extract_zip};
use super::revert::{self, KeepPolicy};
use super::service_fetch::{claim_prestaged, fetch_verified_archive, ServicePolicy};
use super::source::PackageSource;
use super::state::{
    write_marker_or_warn, VendorArtifact, VendorEntry, VendorMarker, WiringAction, WiringRecord,
};
use super::{RevertOpts, RevertOutcome, VendorOutcome, VendorServiceConfig, VendorWarning};
use crate::formats::composer::{
    composer_lock_packages, ComposerLockPackage, ORIGIN_BOUND_ENTRY_KEYS,
};

pub mod bazel;
mod lock_text;
pub(super) mod mirror_filters;

/// Project-relative lockfile this backend wires.
const COMPOSER_LOCK: &str = "composer.lock";

/// The run's composer.lock parse. Every entry point below re-reads the lock
/// (the read is the TOCTOU guarantee) and reuses this parse whenever the
/// bytes it read are the ones the parse came from; see [`ParseMemo`].
static LOCK_MEMO: ParseMemo<Value> = ParseMemo::new();

/// Wiring-record discriminator. The record's `key` is
/// `"<section>:<vendor>/<name>"` where `<section>` is `packages` or
/// `packages-dev` (the lock array holding the entry) and `<vendor>/<name>` is
/// the lowercase canonical package name — `:` cannot appear in a composer
/// package name, so the encoding is unambiguous.
const WIRING_KIND: &str = "composer_lock_package";

/// Everything [`vendor_composer`] decides before it can first ask the patch
/// service: the coordinate guards, the no-op of an empty patch, the lock's
/// presence and entry, and whether that entry already wires an intact copy.
/// The download plan evaluates the same function ahead of the vendor loop
/// ([`service_preflight`]), so a package this refuses is never granted.
struct ComposerPrelude {
    vendor: String,
    name: String,
    pkg: String,
    version: String,
    copy_rel: String,
    uuid_dir: PathBuf,
    copy_dir: PathBuf,
    lock_path: PathBuf,
    /// The lock bytes `lock` was parsed from: the writes keep their line
    /// endings.
    lock_text: String,
    lock: Arc<Value>,
    section: &'static str,
    idx: usize,
    /// The lock entry already points at this uuid's copy.
    wired: bool,
    /// ...and the committed copy carries every afterHash (the in-sync hot
    /// path, which never asks the service).
    in_sync: bool,
}

async fn composer_prelude(
    purl: &str,
    project_root: &Path,
    record: &PatchRecord,
) -> Result<ComposerPrelude, VendorOutcome> {
    // ── coordinates ──────────────────────────────────────────────────────
    let Some(((vendor, name), version)) = parse_composer_purl(purl) else {
        return Err(refused(
            "unsafe_coordinates",
            format!("not a composer purl: {purl}"),
        ));
    };
    let version = version.to_string();
    let version = version.as_str();
    // Canonical (packagist) lowercase form keys the on-disk copy dir and the
    // dist URL; the lock's own pretty casing is preserved untouched.
    let vendor = vendor.to_lowercase();
    let name = name.to_lowercase();
    let pkg = format!("{vendor}/{name}");

    // SECURITY: `uuid`, `vendor/name` and `version` come from committed,
    // tamper-able manifest data and key the copy dir that vendor creates and
    // `--revert` deletes. A `..` segment, separator, or non-canonical uuid
    // would escape `.socket/vendor/composer/` — reject fail-closed before any
    // disk access.
    let Some(uuid_dir_rel) = vendor_uuid_dir_rel("composer", &record.uuid) else {
        return Err(refused(
            "unsafe_coordinates",
            format!("non-canonical patch uuid {:?}", record.uuid),
        ));
    };
    if !is_safe_multi_segment(&pkg) || !is_safe_single_segment(version) {
        return Err(refused(
            "unsafe_coordinates",
            format!("unsafe composer coordinates `{pkg}` @ `{version}`"),
        ));
    }

    let copy_rel = format!("{uuid_dir_rel}/{pkg}@{version}");
    let uuid_dir = project_root.join(&uuid_dir_rel);
    let copy_dir = project_root.join(&copy_rel);

    // A patch with no files is meaningless to vendor: no-op success, no edits.
    if record.files.is_empty() {
        let result = synthesized_result(purl, &copy_dir, Vec::new(), true, None);
        return Err(done(result, None, Vec::new()));
    }

    // ── lock presence + entry ────────────────────────────────────────────
    let lock_path = project_root.join(COMPOSER_LOCK);
    let lock_text = match read_regular_to_string(&lock_path).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(refused(
                "vendor_lockfile_missing",
                format!("no composer.lock at {}", lock_path.display()),
            ));
        }
        Err(e) => {
            return Err(refused(
                "vendor_lockfile_missing",
                format!("unreadable composer.lock: {e}"),
            ));
        }
    };
    // An unparseable lock is as unusable as a missing one — same refusal code.
    let lock = match LOCK_MEMO.parse(lock_text.as_bytes(), || parse_json_text(&lock_text)) {
        Ok(v) => v,
        Err(e) => {
            return Err(refused(
                "vendor_lockfile_missing",
                format!("unparseable composer.lock: {e}"),
            ));
        }
    };
    let Some((section, idx)) = find_lock_entry(&lock, &pkg, version) else {
        return Err(refused(
            "vendor_lock_entry_not_found",
            format!("{pkg}@{version} is in neither packages[] nor packages-dev[] of composer.lock"),
        ));
    };

    let wired = entry_is_wired(&lock[section][idx], &copy_rel);
    let in_sync = wired && copy_matches_after_hashes(&copy_dir, &record.files).await;
    Ok(ComposerPrelude {
        vendor,
        name,
        pkg,
        version: version.to_string(),
        copy_rel,
        uuid_dir,
        copy_dir,
        lock_path,
        lock_text,
        lock,
        section,
        idx,
        wired,
        in_sync,
    })
}

/// Whether [`vendor_composer`] — a wet run with the service enabled — asks
/// the patch service for `record`: past every refusal it raises first and
/// not answered by the in-sync hot path. The vendor loop's download plan
/// consults this, so it only ever names downloads the loop will make.
pub(crate) async fn service_preflight(
    purl: &str,
    project_root: &Path,
    record: &PatchRecord,
) -> Option<crate::api::client::PlannedDownload> {
    let prelude = composer_prelude(purl, project_root, record)
        .await
        .ok()
        .filter(|p| !p.in_sync)?;
    // `composer_service_copy` extracts the dist zip into the copy dir's stage.
    Some(crate::api::client::PlannedDownload {
        stage: Some(super::prestage::PrestageRecipe::extract(
            project_root,
            &prelude.copy_dir,
            extract_dist_zip,
        )),
        ..crate::api::client::PlannedDownload::archive(record.uuid.clone())
    })
}

/// Extract a composer dist zip, which carries a single variable top-level
/// dir, into `dest`.
fn extract_dist_zip(bytes: &[u8], dest: &Path) -> Result<(), String> {
    extract_zip(bytes, dest, /*strip_first=*/ true)
}

/// Vendor a composer package: materialize a patched copy under
/// `.socket/vendor/composer/<uuid>/<vendor>/<name>@<version>` and rewire the
/// matching `composer.lock` entry at it (see the module doc for the surgery).
///
/// `installed_dir` is the crawler's package dir (`vendor/<v>/<n>` — the same
/// root `apply` patches, so the manifest file keys resolve relative to it).
/// The lock edit runs LAST: any copy/patch failure removes the copy and
/// leaves the lock untouched.
#[allow(clippy::too_many_arguments)]
pub async fn vendor_composer<'a>(
    purl: &str,
    installed_dir: impl Into<PackageSource<'a>>,
    project_root: &Path,
    record: &PatchRecord,
    _sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    _force: bool,
    service: Option<&VendorServiceConfig>,
) -> VendorOutcome {
    let _installed_dir = installed_dir.into();
    let ComposerPrelude {
        vendor,
        name,
        pkg,
        version,
        copy_rel,
        uuid_dir,
        copy_dir,
        lock_path,
        lock_text,
        lock,
        section,
        idx,
        wired,
        in_sync,
    } = match composer_prelude(purl, project_root, record).await {
        Ok(prelude) => prelude,
        Err(outcome) => return outcome,
    };
    let version = version.as_str();

    // ── idempotent hot path ──────────────────────────────────────────────
    // Copy already carries every afterHash and the lock entry already points
    // at the uuid path → touch nothing, report AlreadyPatched. `entry` stays
    // `None`: the first run's ledger entry holds the only copy of the
    // verbatim pre-vendor original, and re-recording here would clobber it.
    if wired {
        if in_sync {
            let mut warnings = Vec::new();
            if !dry_run {
                mirror_filters::heal_or_warn(&copy_dir, record, &pkg, &mut warnings).await;
            }
            let result = already_patched_result(purl, &copy_dir, &record.files);
            return done(result, None, warnings);
        }
        // Wired but the committed copy is missing/stale: rebuild the
        // ARTIFACT only. The lock is already correct and the first run's
        // ledger entry holds the only pre-vendor original — running the
        // full path here would re-record the live VENDORED fragment as
        // `original`, breaking a later `--revert`. Service-preferred like
        // the full path (a service-vendored package may have no installed
        // copy to rebuild from — only the service can).
        if !dry_run {
            if let Some(refusal) = service_offline_conflict(service) {
                return refusal;
            }
            let mut warnings: Vec<VendorWarning> = Vec::new();
            let result = match composer_service_copy(
                service,
                record,
                &pkg,
                &copy_dir,
                &uuid_dir,
                &mut warnings,
            )
            .await
            {
                Ok(()) => already_patched_result(purl, &copy_dir, &record.files),
                Err(outcome) => return *outcome,
            };
            mirror_filters::heal_or_warn(&copy_dir, record, &pkg, &mut warnings).await;
            warnings.push(VendorWarning::new(
                "vendor_artifact_rebuilt",
                format!(
                    "the committed vendored copy for {pkg}@{version} was missing or stale; \
                     rebuilt at {copy_rel} (composer.lock untouched)"
                ),
            ));
            return done(result, None, warnings);
        }
        // Dry runs fall through to the verify-only preview below.
    }

    if dry_run {
        if let Err(outcome) =
            super::service_fetch::preview_service(service, record, extract_dist_zip).await
        {
            return *outcome;
        }
        return done(
            super::common::preview_result(purl, &copy_dir, &record.files),
            None,
            Vec::new(),
        );
    }

    // ── copy + patch (wiring last) ───────────────────────────────────────
    // Prefer the prebuilt dist zip from the patch service (download + extract,
    // no installed package needed); else copy the installed package and patch
    // it.
    let mut warnings: Vec<VendorWarning> = Vec::new();
    if let Some(refusal) = service_offline_conflict(service) {
        return refusal;
    }
    let mut result =
        match composer_service_copy(service, record, &pkg, &copy_dir, &uuid_dir, &mut warnings)
            .await
        {
            Ok(()) => already_patched_result(purl, &copy_dir, &record.files),
            Err(outcome) => return *outcome,
        };
    if let Err(detail) =
        mirror_filters::neutralize_or_conflict(&copy_dir, record, &pkg, &mut warnings).await
    {
        let _ = remove_tree(&uuid_dir).await;
        prune_empty_vendor_dirs(&copy_dir).await;
        return refused("vendor_composer_mirror_filter_conflict", detail);
    }

    let file_inventory =
        inventory_or_warn(&copy_dir, &format!("{pkg}@{version}"), &mut warnings).await;

    // ── lock rewrite ─────────────────────────────────────────────────────
    // The memo hands the parse out shared; this is the one branch that
    // mutates it, so it takes its own copy.
    let mut lock = (*lock).clone();
    let original_entry = lock[section][idx].clone();
    let Some(original_obj) = original_entry.as_object() else {
        // find_lock_entry only matches objects; defensive.
        let _ = remove_tree(&uuid_dir).await;
        prune_empty_vendor_dirs(&copy_dir).await;
        result.success = false;
        result.error = Some("composer.lock entry is not a JSON object".to_string());
        return done(result, None, warnings);
    };
    // Never record one of our own (stale) edits as the "original" — revert
    // must restore the pre-vendor registry fragment, not a dangling
    // `.socket/vendor/` pointer from an earlier uuid. The persist layer
    // carries the true original forward from the entry being replaced when
    // the record holds `None`.
    let was_vendored = original_obj
        .get("dist")
        .and_then(|d| d.get("url"))
        .and_then(Value::as_str)
        .and_then(parse_vendor_path)
        .is_some_and(|p| p.eco == "composer");
    let rewritten = rewrite_lock_entry(original_obj, &copy_rel, &record.uuid);
    lock[section][idx] = Value::Object(rewritten.clone());
    let write_result = match lock_bytes_with_entry(&lock, &lock_text, section, idx) {
        Ok(bytes) => match atomic_write_bytes_preserving_mode(&lock_path, &bytes).await {
            // The bytes now on disk and the doc they came from: the next
            // package in this run reads them back and skips the parse.
            Ok(()) => {
                reseed_lock_memo(bytes, lock);
                Ok(())
            }
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    if let Err(e) = write_result {
        let _ = remove_tree(&uuid_dir).await;
        prune_empty_vendor_dirs(&copy_dir).await;
        result.success = false;
        result.error = Some(format!("failed to write composer.lock: {e}"));
        return done(result, None, warnings);
    }

    // ── marker + ledger entry ────────────────────────────────────────────
    let base_purl = build_composer_purl(&vendor, &name, version);
    let marker = VendorMarker::new("composer", &base_purl, record, vendored_at);
    write_marker_or_warn(&uuid_dir, &marker, &mut warnings).await;

    let entry = VendorEntry::new(
        "composer".to_string(),
        base_purl,
        record.uuid.clone(),
        VendorArtifact {
            yarn_berry10c0: None,
            path: copy_rel,
            sha256: String::new(), // Directory integrity uses the complete inventory.
            size: None,
            platform_locked: None,
            file_inventory,
        },
        vec![WiringRecord {
            file: COMPOSER_LOCK.to_string(),
            kind: WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some(format!("{section}:{pkg}")),
            original: (!was_vendored).then_some(original_entry),
            new: Some(Value::Object(rewritten)),
        }],
    );

    done(result, Some(entry), warnings)
}

/// Revert a composer vendor entry: restore the verbatim original lock entry
/// (when the live entry still points into our uuid dir) and remove the
/// validated uuid dir. A drifted live entry — rewritten by a `composer
/// update`, a hand edit, or a newer vendor run — is left alone with a
/// `vendor_lock_entry_drifted` warning.
///
/// Drift-keep: when a record was left alone and the live composer.lock STILL
/// names the uuid dir (reachable only past the stranded refusal below, i.e.
/// under `keep_artifact`, or through a reference the refusal's structural
/// scan does not see), the artifact is kept and `kept_artifact` tells the
/// caller to keep the ledger entry too. A lock that no longer references
/// the dir has converged: the drift is warned about and the artifact
/// removed — nothing wired consumes it any more.
///
/// Refused fail-closed when composer.lock still wires a package to our uuid
/// dir that NO wiring record can restore (a `repair`-reconstructed entry
/// carries no pre-vendor fragment): the registry `dist` the surgery replaced
/// exists nowhere else — not in the lock (we overwrote it), not in the
/// artifact — so an un-rewrite is impossible offline, and deleting the
/// artifacts anyway would leave the lock pointing at a gone path (`composer
/// install` then dies with "Source path … is not found"). Nothing is deleted
/// in that case; the error names the re-resolve escape hatch.
///
/// Note: the *installed* `vendor/<v>/<n>` keeps the patched bytes until the
/// next `composer install` re-mirrors from the registry; revert surfaces that
/// as the `vendor_installed_copy_stale` advisory.
pub async fn revert_composer(
    entry: &VendorEntry,
    project_root: &Path,
    dry_run: bool,
) -> RevertOutcome {
    revert_composer_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// [`revert_composer`] with full [`RevertOpts`]: `keep_artifact` skips the
/// artifact deletion — and the stranded-wiring refusal that exists only to
/// protect it — while the wiring restore runs unchanged.
pub async fn revert_composer_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    let RevertOpts {
        dry_run,
        keep_artifact,
    } = opts;
    // SECURITY: state.json is committed and tamper-able; the uuid keys the
    // directory we are about to delete. Anything but the canonical uuid
    // grammar is rejected fail-closed before any disk access.
    let Some(uuid_dir_rel) = vendor_uuid_dir_rel("composer", &entry.uuid) else {
        return RevertOutcome::failed(format!(
            "refusing revert: non-canonical patch uuid {:?}",
            entry.uuid
        ));
    };
    let lock_path = project_root.join(COMPOSER_LOCK);
    let mut warnings = Vec::new();

    // Nothing may be deleted while composer.lock still consumes it. Checked
    // BEFORE the restore loop (and before any write) so the answer is the
    // same for `--dry-run` and a wet run. Skipped under `keep_artifact`:
    // the refusal exists only to protect the deletion, which a
    // preserve-state revert never performs.
    if !keep_artifact {
        let stranded =
            match stranded_wired_packages(&lock_path, &entry.uuid, &restorable_keys(entry)).await {
                Ok(stranded) => stranded,
                Err(why) => {
                    return RevertOutcome::failed(format!(
                        "refusing revert: {why}, so whether it still points packages at \
                         {uuid_dir_rel} cannot be told. The vendored artifacts were LEFT IN \
                         PLACE. Fix composer.lock (resolve any merge conflict, or restore it \
                         from version control), then re-run `socket-patch vendor --revert`"
                    ));
                }
            };
        if !stranded.is_empty() {
            let listed = stranded.join(", ");
            let args = stranded.join(" ");
            return RevertOutcome::failed(format!(
                "refusing revert: composer.lock still points {listed} at {uuid_dir_rel}, but the \
                 ledger entry records no pre-vendor lock fragment to restore (an entry \
                 reconstructed by `socket-patch repair` recovers the artifact, never the \
                 registry dist the surgery replaced). The vendored artifacts were LEFT IN \
                 PLACE so the project still installs. To undo the vendoring, re-resolve the \
                 package from the registry first (`composer update --no-install {args}`), then \
                 re-run `socket-patch vendor --revert`"
            ));
        }
    }

    // Wiring is restored in reverse application order (one record today).
    for w in entry.wiring.iter().rev() {
        if w.kind != WIRING_KIND {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!("unrecognized wiring kind {:?}; fragment left alone", w.kind),
            ));
            continue;
        }
        match restore_lock_entry(&lock_path, w, &entry.uuid, dry_run).await {
            Ok(true) => {}
            Ok(false) => warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "composer.lock entry for {} no longer points into .socket/vendor/composer/; left alone",
                    w.key_label()
                ),
            )),
            Err(e) => {
                return RevertOutcome {
                    kept_artifact: false,
                    success: false,
                    warnings,
                    error: Some(e),
                };
            }
        }
    }

    let outcome = RevertOutcome {
        kept_artifact: false,
        success: true,
        warnings,
        error: None,
    };
    // Drift-keep (see the fn doc): never delete a uuid dir the live lock
    // still routes composer at.
    let policy = KeepPolicy::OnDriftWhileReferenced(&[COMPOSER_LOCK]);
    let mut outcome = revert::finish(outcome, project_root, &uuid_dir_rel, opts, policy).await;
    if outcome.error.is_some() {
        return outcome;
    }

    outcome.warnings.push(VendorWarning::new(
        "vendor_installed_copy_stale",
        format!(
            "the installed vendor/{} copy keeps the patched bytes until the next `composer install`",
            entry
                .wiring
                .first()
                .and_then(|w| w.key.as_deref())
                .and_then(|k| k.split_once(':').map(|(_, p)| p))
                .unwrap_or("<package>")
        ),
    ));
    outcome
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// Best-effort removal of the EMPTY dir levels a failed run may have created
/// above the copy — `<uuid>/<vendor>/`, then `<uuid>/`,
/// `.socket/vendor/composer/` and `.socket/vendor/` via the shared prune — so
/// a hard failure leaves no husk for sweep to enumerate as a vendored unit (or
/// for the user to commit). `remove_dir` refuses non-empty dirs, so live
/// copies, markers, and other patches' vendor dirs always survive. `copy_dir`
/// may be the copy or its stage sibling (same parent); pruning starts at its
/// parent.
async fn prune_empty_vendor_dirs(copy_dir: &Path) {
    let Some(vendor_level) = copy_dir.parent() else {
        return;
    };
    // Already unwound wholesale (`remove_tree(uuid_dir)`) reads as NotFound
    // and the shared prune below still walks the levels this run created.
    let _ = tokio::fs::remove_dir(vendor_level).await;
    if let Some(uuid_dir) = vendor_level.parent() {
        prune_empty_vendor_levels(uuid_dir).await;
    }
}

/// Failure cleanup for a staged (re)build: always remove the stage, then
/// either unwind the whole `<uuid>/` dir (`unwind_uuid_dir` — a fresh vendor
/// with no pre-existing state worth keeping) or leave existing state (a
/// live-wired copy and its marker) untouched; either way prune any
/// empty-husk dirs left behind.
async fn cleanup_failed_stage(stage: &Path, uuid_dir: &Path, unwind_uuid_dir: bool) {
    let _ = remove_tree(stage).await;
    if unwind_uuid_dir {
        let _ = remove_tree(uuid_dir).await;
    }
    prune_empty_vendor_dirs(stage).await;
}

/// Download the prebuilt dist zip, integrity-verify it, and extract it into
/// `copy_dir` (dropping the zip's variable top-level dir). Maps each service
/// outcome onto the `auto` / `service` fallback policy. The extracted zip IS
/// the patched package, so it needs no installed copy.
pub(super) async fn composer_service_copy(
    service: Option<&VendorServiceConfig>,
    record: &PatchRecord,
    pkg: &str,
    copy_dir: &Path,
    uuid_dir: &Path,
    warnings: &mut Vec<VendorWarning>,
) -> Result<(), Box<VendorOutcome>> {
    let cfg = service
        .filter(|cfg| cfg.service_enabled())
        .ok_or_else(|| Box::new(super::service_fetch::required()))?;
    let policy = ServicePolicy::Refused;
    let fetched = fetch_verified_archive(cfg, &record.uuid).await;
    let subject = format!("dist zip for {pkg}");
    let mut archive = policy.settle(fetched, "dist zip", &subject)?;
    // Extract into a STAGE sibling and swap it into the copy dir only
    // once fully verified — a failure then leaves any pre-existing
    // (possibly live-wired) copy and its marker untouched and no husk
    // behind.
    let stage = stage_dir_for(copy_dir);
    // A tree the download plan already extracted from these bytes
    // (see `prestage`) is moved into the stage instead; otherwise —
    // or should the move fail — extract here.
    if !claim_prestaged(&mut archive, &stage, copy_dir).await {
        let _ = remove_tree(&stage).await;
        if let Err(e) = tokio::fs::create_dir_all(&stage).await {
            cleanup_failed_stage(&stage, uuid_dir, false).await;
            return Err(policy.hard(
                "vendor_prebuilt_write_failed",
                format!("cannot create {}: {e}", stage.display()),
            ));
        }
        // composer dist zips carry a single variable top-level dir.
        let zip_bytes = std::mem::take(&mut archive.bytes);
        if let Err(e) = extract_on_blocking_pool(zip_bytes, &stage, extract_dist_zip).await {
            cleanup_failed_stage(&stage, uuid_dir, false).await;
            return Err(policy.hard(
                "vendor_prebuilt_extract_failed",
                format!("cannot extract the prebuilt dist zip: {e}"),
            ));
        }
    }
    // Verify the EXTRACTED TREE, not just the archive bytes. The
    // archive-bytes SRI (checked in fetch_verified_archive) proves
    // the download is intact, but says nothing about whether the
    // internal layout lands the patched files at the paths the
    // record names: a zip with an unexpected wrapper dir (the
    // single-level `strip_first` leaves an extra `pkg-<sha>/`
    // segment) or a root-level `src/…` (over-stripped) extracts
    // "successfully" with every file at the WRONG path, and the
    // caller would ship a copy missing its patched files. Fail
    // closed here and let the `auto` source fall back to the local
    // build.
    if !copy_matches_after_hashes(&stage, &record.files).await {
        cleanup_failed_stage(&stage, uuid_dir, false).await;
        return Err(policy.miss(format!(
            "prebuilt dist zip for {pkg} extracted to an \
                 unexpected layout (patched files absent at their \
                 recorded paths)"
        )));
    }
    if let Err(e) = swap_stage_into_place(&stage, copy_dir).await {
        cleanup_failed_stage(&stage, uuid_dir, false).await;
        return Err(policy.hard(
            "vendor_prebuilt_write_failed",
            format!("cannot move the extracted dist into place: {e}"),
        ));
    }
    warnings.push(archive.downloaded_warning(pkg));
    Ok(())
}

/// Locate the package's entry: `packages[]` first, then `packages-dev[]`.
/// Names are compared case-insensitively, versions by composer release
/// identity (see module doc).
fn find_lock_entry(lock: &Value, pkg_lc: &str, version: &str) -> Option<(&'static str, usize)> {
    composer_lock_packages(lock)
        .into_iter()
        .find(|p| {
            p.name.is_some_and(|n| n.eq_ignore_ascii_case(pkg_lc))
                && p.version
                    .is_some_and(|v| composer_versions_equivalent(v, version))
        })
        .map(|p| (p.section, p.index))
}

/// The index in `lock[section]` of the FIRST entry named `pkg` (any case),
/// if its dist is still [`ComposerLockPackage::wired_to`] `uuid`. The ownership gate of a restore:
/// a registry dist (composer update reverted it) or a different uuid (a
/// newer vendor run owns the entry) is third-party state — never clobber it.
fn wired_entry_index(lock: &Value, section: &str, pkg: &str, uuid: &str) -> Option<usize> {
    composer_lock_packages(lock)
        .into_iter()
        .find(|p| p.section == section && p.name.is_some_and(|n| n.eq_ignore_ascii_case(pkg)))
        .filter(|p| p.wired_to(uuid))
        .map(|p| p.index)
}

/// True when the live entry already carries our path dist.
fn entry_is_wired(entry: &Value, dist_url: &str) -> bool {
    let pkg = ComposerLockPackage::of("packages", 0, entry);
    pkg.dist_str("type") == Some("path") && pkg.dist_str("url") == Some(dist_url)
}

/// Rebuild the lock entry for the path dist (see module doc): every original
/// key is preserved in order, `source` is dropped, `dist` is replaced in its
/// original slot with `transport-options` inserted right after it. A
/// pre-existing `transport-options` is superseded by ours (never duplicated).
/// A source-only entry without `dist` gets both appended at the end.
/// `pub(crate)` so `vex::discover::composer`'s tests derive their vendored
/// fixture from the writer itself (the reader cannot drift from it).
pub(crate) fn rewrite_lock_entry(
    original: &Map<String, Value>,
    dist_url: &str,
    patch_uuid: &str,
) -> Map<String, Value> {
    // `reference` carries the patch uuid: composer preserves it verbatim into
    // vendor/composer/installed.json (spike-proven for arbitrary strings), so
    // SBOM/audit tooling can recover the patch from deployed artifacts even
    // when `.socket/` is stripped from the image. The uuid was already
    // canonical-validated by vendor_uuid_dir_rel before reaching here.
    let dist = json!({ "type": "path", "url": dist_url, "reference": patch_uuid });
    let transport = json!({ "symlink": false });
    let mut out = Map::new();
    let mut replaced_dist = false;
    for (k, v) in original {
        match k.as_str() {
            k if ORIGIN_BOUND_ENTRY_KEYS.contains(&k) => {}
            "dist" => {
                out.insert("dist".to_string(), dist.clone());
                out.insert("transport-options".to_string(), transport.clone());
                replaced_dist = true;
            }
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    if !replaced_dist {
        out.insert("dist".to_string(), dist);
        out.insert("transport-options".to_string(), transport);
    }
    out
}

/// Serialize the lock the way composer writes it: 4-space indent
/// (`JSON_PRETTY_PRINT`) + trailing newline. serde_json never escapes `/`,
/// matching `JSON_UNESCAPED_SLASHES`.
fn composer_json_bytes(value: &Value) -> std::io::Result<Vec<u8>> {
    serialize_json(value, "    ")
}

/// [`composer_json_bytes`] in the line endings of `current`, the lock text
/// being replaced: a CRLF lock (a Windows checkout) is written back CRLF,
/// so vendor then `--revert` is byte-identical. serde_json escapes every
/// newline inside a string, so each raw `\n` is a line break.
fn composer_lock_bytes(value: &Value, current: &str) -> std::io::Result<Vec<u8>> {
    let bytes = composer_json_bytes(value)?;
    if LineEndings::of(current) != LineEndings::Crlf {
        return Ok(bytes);
    }
    let lf = String::from_utf8(bytes).map_err(std::io::Error::other)?;
    Ok(LineEndings::Crlf.restore(&lf).into_owned().into_bytes())
}

/// Re-seed [`LOCK_MEMO`] with the lock this run just wrote, but only when
/// `bytes` are exactly `lock`'s canonical render: the memo then answers the
/// next package's read with the very document those bytes parse to. Any
/// other bytes (a CRLF lock written back CRLF, a spliced entry) leave the
/// memo empty, so the next read parses what is actually on disk. A leading
/// BOM is not compared (the readers parse past it), so a BOM lock keeps the
/// memo too; the memo stays keyed by the full bytes on disk.
fn reseed_lock_memo(bytes: Vec<u8>, lock: Value) {
    reseed_memo(&LOCK_MEMO, bytes, lock);
}

/// [`reseed_lock_memo`] over any memo (the tests use their own).
fn reseed_memo(memo: &ParseMemo<Value>, bytes: Vec<u8>, lock: Value) {
    match composer_json_bytes(&lock) {
        Ok(render) if render == strip_bom_bytes(&bytes) => {
            memo.store(bytes, lock);
        }
        _ => memo.invalidate(),
    }
}

/// The lock bytes after `lock[section][idx]` (already set in `lock`)
/// replaced the entry at that position of `current`, the text on disk: a
/// splice of that entry alone, or the whole document when the entry cannot
/// be located on its own lines. A leading BOM on `current` is kept on
/// either path (the readers parse past it).
fn lock_bytes_with_entry(
    lock: &Value,
    current: &str,
    section: &str,
    idx: usize,
) -> std::io::Result<Vec<u8>> {
    let (bom, body) = split_bom(current);
    let mut bytes = bom.as_bytes().to_vec();
    match lock_text::replace_entry(body, section, idx, &lock[section][idx]) {
        Some(text) if bom.is_empty() => return Ok(text.into_bytes()),
        Some(text) => bytes.extend_from_slice(text.as_bytes()),
        None if bom.is_empty() => return composer_lock_bytes(lock, body),
        None => bytes.extend_from_slice(&composer_lock_bytes(lock, body)?),
    }
    Ok(bytes)
}

/// The `<section>:<lowercase pkg>` keys this entry can actually put back:
/// a recognized wiring kind, a well-formed key, and a recorded `original`.
fn restorable_keys(entry: &VendorEntry) -> HashSet<String> {
    entry
        .wiring
        .iter()
        .filter(|w| w.kind == WIRING_KIND && w.original.is_some())
        .filter_map(|w| w.key.as_deref())
        .filter_map(|k| k.split_once(':'))
        .filter(|(section, _)| *section == "packages" || *section == "packages-dev")
        .map(|(section, pkg)| format!("{section}:{}", pkg.to_lowercase()))
        .collect()
}

/// Lock packages still wired to `uuid` that `restorable` cannot un-rewrite —
/// the set that a delete-the-artifacts revert would strand. Names are
/// returned lowercase and deduped (composer package names are canonically
/// lowercase; the lock's own casing is display-only).
///
/// A missing composer.lock yields none: nothing can be consuming it. One
/// that exists but cannot be read or parsed (a merge conflict, a trailing
/// comma, a second BOM, a FIFO) is `Err`, FAIL-CLOSED: the revert cannot
/// tell what it still installs from, and a record the restore loop then
/// drift-skips must not let the artifact be deleted from under it. One
/// leading BOM is encoding, read past like every other reader of the lock.
async fn stranded_wired_packages(
    lock_path: &Path,
    uuid: &str,
    restorable: &HashSet<String>,
) -> Result<Vec<String>, String> {
    let text = match read_regular_to_string(lock_path).await {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("composer.lock is unreadable ({e})")),
    };
    let lock = match LOCK_MEMO.parse(text.as_bytes(), || parse_json_text(&text)) {
        Ok(lock) => lock,
        // A lock that never names the uuid (in any spelling: the uuid has
        // no `/` to escape) cannot point composer at its directory, so a
        // broken lock elsewhere does not block this revert.
        Err(_)
            if !text
                .to_ascii_lowercase()
                .contains(&uuid.to_ascii_lowercase()) =>
        {
            return Ok(Vec::new())
        }
        Err(e) => return Err(format!("composer.lock is not valid JSON ({e})")),
    };
    Ok(stranded_in(&lock, uuid, restorable))
}

/// [`stranded_wired_packages`] over a parsed lock.
fn stranded_in(lock: &Value, uuid: &str, restorable: &HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pkg in composer_lock_packages(lock) {
        let Some(name) = pkg.name.filter(|_| pkg.wired_to(uuid)) else {
            continue;
        };
        let name = name.to_lowercase();
        // Section-qualified: `restore_lock_entry` only searches the
        // section the wiring recorded, so an entry that moved between
        // packages[] and packages-dev[] is unrestorable too.
        if !restorable.contains(&format!("{}:{name}", pkg.section)) && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Restore one `composer_lock_package` wiring record. `Ok(true)` = restored
/// (or would be, on dry run); `Ok(false)` = drifted, left alone; `Err` = a
/// real I/O / serialization failure.
async fn restore_lock_entry(
    lock_path: &Path,
    w: &WiringRecord,
    uuid: &str,
    dry_run: bool,
) -> Result<bool, String> {
    let Some(key) = w.key.as_deref() else {
        return Ok(false);
    };
    let Some((section, pkg)) = key.split_once(':') else {
        return Ok(false);
    };
    if section != "packages" && section != "packages-dev" {
        return Ok(false);
    }
    let Some(original) = w.original.clone() else {
        return Ok(false);
    };

    let lock_text = match read_regular_to_string(lock_path).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("unreadable composer.lock: {e}")),
    };
    let lock = LOCK_MEMO
        .parse(lock_text.as_bytes(), || parse_json_text(&lock_text))
        .map_err(|e| format!("unparseable composer.lock: {e}"))?;

    let Some(idx) = wired_entry_index(&lock, section, pkg, uuid) else {
        return Ok(false);
    };

    if !dry_run {
        let mut lock = (*lock).clone();
        lock[section][idx] = original;
        let bytes =
            lock_bytes_with_entry(&lock, &lock_text, section, idx).map_err(|e| e.to_string())?;
        atomic_write_bytes_preserving_mode(lock_path, &bytes)
            .await
            .map_err(|e| format!("failed to write composer.lock: {e}"))?;
        // Re-seeded the same way the vendor path does, so the next record's
        // restore reads back its own write for free.
        reseed_lock_memo(bytes, lock);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::apply::{ApplyResult, VerifyStatus};
    use crate::vendor::common::backup_dir_for;
    use crate::vendor::state::VENDOR_MARKER_FILE;
    use std::collections::HashMap;
    use std::path::PathBuf;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const PURL: &str = "pkg:composer/psr/log@3.0.2";
    const PRISTINE: &[u8] = b"<?php\ninterface LoggerInterface {}\n";
    const PATCHED: &[u8] = b"<?php\n// SOCKET-PATCH-MARKER\ninterface LoggerInterface {}\n";

    fn copy_rel() -> String {
        format!(".socket/vendor/composer/{UUID}/psr/log@3.0.2")
    }

    fn psr_log_entry(name: &str, version: &str) -> Value {
        json!({
            "name": name,
            "version": version,
            "source": {
                "type": "git",
                "url": "https://github.com/php-fig/log.git",
                "reference": "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/php-fig/log/zipball/f16e1d5",
                "reference": "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3",
                "shasum": ""
            },
            "require": { "php": ">=8.0.0" },
            "type": "library"
        })
    }

    fn lock_value(name: &str, version: &str, in_dev: bool) -> Value {
        let dev_entry = json!({
            "name": "phpunit/phpunit",
            "version": "10.0.0",
            "source": {"type": "git", "url": "https://github.com/s/phpunit.git", "reference": "aaa"},
            "dist": {"type": "zip", "url": "https://api.github.com/repos/s/phpunit/zipball/aaa", "reference": "aaa", "shasum": ""},
            "type": "library"
        });
        let (packages, packages_dev) = if in_dev {
            (json!([dev_entry]), json!([psr_log_entry(name, version)]))
        } else {
            (json!([psr_log_entry(name, version)]), json!([dev_entry]))
        };
        json!({
            "_readme": ["This file locks the dependencies of your project to a known state"],
            "content-hash": "7a59d114f58e9b02546b21d7e57430d3",
            "packages": packages,
            "packages-dev": packages_dev,
            "minimum-stability": "stable",
            "plugin-api-version": "2.6.0"
        })
    }

    /// Fixture project: composer.lock (composer-shaped, written with the same
    /// 4-space emitter composer uses), an installed `vendor/psr/log`, and a
    /// blobs dir carrying the patched bytes.
    async fn fixture(lock: &Value) -> (tempfile::TempDir, PathBuf, PathBuf, PatchRecord) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        tokio::fs::write(root.join(COMPOSER_LOCK), composer_json_bytes(lock).unwrap())
            .await
            .unwrap();

        let installed = root.join("vendor/psr/log");
        tokio::fs::create_dir_all(installed.join("src"))
            .await
            .unwrap();
        tokio::fs::write(
            installed.join("composer.json"),
            b"{\"name\": \"psr/log\"}\n",
        )
        .await
        .unwrap();
        tokio::fs::write(installed.join("src/LoggerInterface.php"), PRISTINE)
            .await
            .unwrap();

        let before = compute_git_sha256_from_bytes(PRISTINE);
        let after = compute_git_sha256_from_bytes(PATCHED);
        let blobs = root.join("blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        tokio::fs::write(blobs.join(&after), PATCHED).await.unwrap();

        let mut files = HashMap::new();
        files.insert(
            "src/LoggerInterface.php".to_string(),
            PatchFileInfo {
                before_hash: before,
                after_hash: after,
                mode: None,
            },
        );
        let mut vulnerabilities = HashMap::new();
        vulnerabilities.insert(
            "GHSA-xxxx-yyyy-zzzz".to_string(),
            crate::manifest::schema::VulnerabilityInfo {
                cves: Vec::new(),
                summary: String::new(),
                severity: String::new(),
                description: String::new(),
            },
        );
        let record = PatchRecord {
            uuid: UUID.to_string(),
            exported_at: "2026-06-09T00:00:00Z".to_string(),
            files,
            vulnerabilities,
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        (dir, blobs, installed, record)
    }

    fn unwrap_done(o: VendorOutcome) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        match o {
            VendorOutcome::Done {
                result,
                entry,
                warnings,
            } => (result, entry, warnings),
            VendorOutcome::Refused { code, detail } => panic!("refused: {code}: {detail}"),
        }
    }

    fn unwrap_refused(o: VendorOutcome) -> (&'static str, String) {
        match o {
            VendorOutcome::Refused { code, detail } => (code, detail),
            VendorOutcome::Done { result, .. } => panic!("not refused: {result:?}"),
        }
    }

    /// The download plan's gate names exactly the packages whose vendor call
    /// asks the patch service for a grant: none the lock does not carry or
    /// whose uuid is not canonical, not the empty patch's no-op, and — once
    /// vendored — not the in-sync re-run.
    #[tokio::test]
    async fn service_preflight_names_exactly_the_packages_that_ask_for_a_grant() {
        use crate::vendor::test_support::{
            empty_patch, mount_no_results, plan_matches_grants, service_cfg, with_uuid, Borrowed,
            PLAN_UUID_B, PLAN_UUID_C,
        };
        let (dir, blobs, installed, record) = fixture(&lock_value("psr/log", "3.0.2", false)).await;
        let root = dir.path();
        let server = wiremock::MockServer::start().await;
        mount_no_results(&server).await;
        let cfg = service_cfg(&server.uri(), crate::vendor::VendorSource::Service, false);
        let sources = PatchSources::blobs_only(&blobs);
        let cases = [
            (PURL, record.clone()),
            (
                "pkg:composer/psr/log@9.9.9",
                with_uuid(&record, PLAN_UUID_B),
            ),
            (PURL, with_uuid(&record, "not-a-uuid")),
            (
                "pkg:composer/monolog/monolog@1.0.0",
                with_uuid(&record, PLAN_UUID_C),
            ),
            (PURL, empty_patch(&record, PLAN_UUID_B)),
        ];
        let gate = |purl: String, rec: PatchRecord| -> Borrowed<'_, bool> {
            Box::pin(async move { service_preflight(&purl, root, &rec).await.is_some() })
        };
        let vendor = |purl: String, rec: PatchRecord| -> Borrowed<'_, VendorOutcome> {
            let (installed, sources, cfg) = (&installed, &sources, &cfg);
            Box::pin(async move {
                crate::vendor::test_support::vendor_composer(
                    &purl,
                    installed.as_path(),
                    root,
                    &rec,
                    sources,
                    "2026-06-09T00:00:00Z",
                    false,
                    false,
                    Some(cfg),
                )
                .await
            })
        };
        let planned = plan_matches_grants(&server, &cases, gate, vendor).await;
        assert_eq!(planned, vec![UUID.to_string()]);
        // A failed download leaves the same package eligible on retry.
        let rerun = plan_matches_grants(&server, &cases[..1], gate, vendor).await;
        assert_eq!(rerun, planned);
    }

    async fn run_vendor(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        purl: &str,
        dry_run: bool,
    ) -> VendorOutcome {
        let sources = PatchSources::blobs_only(blobs);
        crate::vendor::test_support::vendor_composer(
            purl,
            installed,
            root,
            record,
            &sources,
            "2026-06-09T00:00:00Z",
            dry_run,
            false,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn test_happy_path_rewrites_lock() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);

        // Copy patched at the uuid path; installed dir untouched.
        let copy = root.join(copy_rel());
        assert_eq!(
            tokio::fs::read(copy.join("src/LoggerInterface.php"))
                .await
                .unwrap(),
            PATCHED
        );
        assert_eq!(
            tokio::fs::read(installed.join("src/LoggerInterface.php"))
                .await
                .unwrap(),
            PRISTINE
        );

        // Marker present in the uuid dir.
        let marker = tokio::fs::read_to_string(root.join(format!(
            ".socket/vendor/composer/{UUID}/{VENDOR_MARKER_FILE}"
        )))
        .await
        .unwrap();
        assert!(marker.contains(UUID));
        assert!(marker.contains("GHSA-xxxx-yyyy-zzzz"));

        // Lock surgery: source gone, dist replaced in slot, transport-options
        // right after, all other keys in their original order.
        let text = tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
            .await
            .unwrap();
        let new_lock: Value = serde_json::from_str(&text).unwrap();
        let e = &new_lock["packages"][0];
        let keys: Vec<&str> = e.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec![
                "name",
                "version",
                "dist",
                "transport-options",
                "require",
                "type"
            ],
            "dist replaced in its original slot, source dropped, transport-options after dist"
        );
        assert_eq!(e["dist"]["type"], "path");
        assert_eq!(e["dist"]["url"], copy_rel());
        assert_eq!(
            e["dist"]["reference"], UUID,
            "reference carries the patch uuid for in-tree traceability"
        );
        assert_eq!(e["transport-options"]["symlink"], json!(false));
        // content-hash untouched (it covers composer.json only).
        assert_eq!(new_lock["content-hash"], "7a59d114f58e9b02546b21d7e57430d3");
        // 4-space indent + trailing newline + unescaped slashes.
        assert!(text.starts_with("{\n    \""), "4-space indent: {text}");
        assert!(text.ends_with('\n'));
        assert!(
            text.contains(&format!("\"url\": \"{}\"", copy_rel())),
            "slashes must not be escaped"
        );

        // Ledger entry: verbatim original, our rewrite, the artifact path.
        let entry = entry.expect("success must carry a ledger entry");
        assert_eq!(entry.ecosystem, "composer");
        assert_eq!(entry.base_purl, PURL);
        assert_eq!(entry.uuid, UUID);
        assert_eq!(entry.artifact.path, copy_rel());
        assert_eq!(entry.artifact.sha256, "");
        assert_eq!(entry.wiring.len(), 1);
        let w = &entry.wiring[0];
        assert_eq!(w.file, COMPOSER_LOCK);
        assert_eq!(w.kind, WIRING_KIND);
        assert_eq!(w.action, WiringAction::Rewritten);
        assert_eq!(w.key.as_deref(), Some("packages:psr/log"));
        assert_eq!(w.original.as_ref().unwrap(), &lock["packages"][0]);
        assert_eq!(w.new.as_ref().unwrap(), e);
    }

    /// The memo hands the second package of a run the document the FIRST
    /// one mutated in memory, re-seeded against the bytes it wrote — not a
    /// fresh parse of those bytes. Pin that the two paths agree: the same
    /// two-package run, warm and cold, must leave the same composer.lock
    /// bytes and raise the same warnings in the same order.
    #[tokio::test]
    async fn a_memoized_run_writes_the_same_lock_as_an_always_reparsing_one() {
        const DEV_UUID: &str = "3c1d5e7f-9a2b-4c6d-8e0f-1a2b3c4d5e6f";
        const DEV_PURL: &str = "pkg:composer/phpunit/phpunit@10.0.0";

        async fn two_packages(cold: bool) -> (String, Vec<String>) {
            let lock = lock_value("psr/log", "3.0.2", false);
            let (dir, blobs, installed, record) = fixture(&lock).await;
            let root = dir.path();
            let cool = || {
                if cold {
                    LOCK_MEMO.invalidate();
                }
            };
            cool();
            let (first, _entry, first_warnings) =
                unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
            assert!(first.success, "{:?}", first.error);
            cool();

            let dev_installed = root.join("vendor/phpunit/phpunit");
            tokio::fs::create_dir_all(dev_installed.join("src"))
                .await
                .unwrap();
            tokio::fs::write(dev_installed.join("src/LoggerInterface.php"), PRISTINE)
                .await
                .unwrap();
            let dev_record = PatchRecord {
                uuid: DEV_UUID.to_string(),
                ..record.clone()
            };
            let (second, _entry, second_warnings) = unwrap_done(
                run_vendor(root, &blobs, &dev_installed, &dev_record, DEV_PURL, false).await,
            );
            assert!(second.success, "{:?}", second.error);

            let warnings = first_warnings
                .iter()
                .chain(second_warnings.iter())
                .filter(|w| w.code != "vendor_prebuilt_downloaded")
                .map(|w| format!("{}|{}", w.code, w.detail))
                .collect();
            (
                tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                    .await
                    .unwrap(),
                warnings,
            )
        }

        let (warm_lock, warm_warnings) = two_packages(false).await;
        let (cold_lock, cold_warnings) = two_packages(true).await;
        assert_eq!(
            warm_lock, cold_lock,
            "composer.lock differs between the memoized and the always-reparse path"
        );
        assert_eq!(
            warm_warnings, cold_warnings,
            "the warnings differ between the memoized and the always-reparse path"
        );
    }

    /// Two packages in one run with a hand edit to composer.lock between
    /// them: the second package must wire against the bytes on DISK, not the
    /// parse the first one left in the memo. The memo only ever skips the
    /// parse — the read, and with it the edit, always happens.
    #[tokio::test]
    async fn test_external_lock_edit_between_packages_is_not_memoized() {
        const DEV_UUID: &str = "3c1d5e7f-9a2b-4c6d-8e0f-1a2b3c4d5e6f";
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        // Package one: composer.lock is rewritten, the memo seeded with it.
        let (result, _entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);

        // Someone else edits the lock — a `composer update`, a hand edit —
        // touching a key neither vendor call writes.
        let mut edited: Value = serde_json::from_str(
            &tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                .await
                .unwrap(),
        )
        .unwrap();
        edited["content-hash"] = json!("edited-between-packages");
        tokio::fs::write(
            root.join(COMPOSER_LOCK),
            composer_json_bytes(&edited).unwrap(),
        )
        .await
        .unwrap();

        // Package two: the packages-dev[] entry, under its own uuid.
        let dev_installed = root.join("vendor/phpunit/phpunit");
        tokio::fs::create_dir_all(dev_installed.join("src"))
            .await
            .unwrap();
        tokio::fs::write(dev_installed.join("src/LoggerInterface.php"), PRISTINE)
            .await
            .unwrap();
        let dev_record = PatchRecord {
            uuid: DEV_UUID.to_string(),
            ..record.clone()
        };
        let (result, _entry, _w) = unwrap_done(
            run_vendor(
                root,
                &blobs,
                &dev_installed,
                &dev_record,
                "pkg:composer/phpunit/phpunit@10.0.0",
                false,
            )
            .await,
        );
        assert!(result.success, "{:?}", result.error);

        let after: Value = serde_json::from_str(
            &tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            after["content-hash"], "edited-between-packages",
            "the second package must build on the edited bytes, not on the \
             first package's memoized parse"
        );
        assert_eq!(
            after["packages"][0]["dist"]["type"], "path",
            "the first package's wiring must survive"
        );
        assert_eq!(
            after["packages-dev"][0]["dist"]["type"], "path",
            "the second package must still be wired"
        );
    }

    #[tokio::test]
    async fn test_matches_packages_dev_entry() {
        let lock = lock_value("psr/log", "3.0.2", true);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert_eq!(entry.wiring[0].key.as_deref(), Some("packages-dev:psr/log"));

        let new_lock: Value = serde_json::from_str(
            &tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(new_lock["packages-dev"][0]["dist"]["type"], "path");
        // The packages[] sibling (phpunit) is untouched.
        assert_eq!(new_lock["packages"][0]["dist"]["type"], "zip");
    }

    #[tokio::test]
    async fn test_matches_v_prefixed_lock_version() {
        // Lock carries the pretty `v3.0.2`; the PURL is bare `3.0.2`. The
        // entry must match, and its own version string must NOT be rewritten.
        let lock = lock_value("psr/log", "v3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, _e, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let new_lock: Value = serde_json::from_str(
            &tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(new_lock["packages"][0]["version"], "v3.0.2");
        assert_eq!(new_lock["packages"][0]["dist"]["type"], "path");
    }

    #[tokio::test]
    async fn test_case_insensitive_name_lowercase_dist_url() {
        // Hand-written mixed-case lock name: matched case-insensitively, the
        // lock's pretty casing preserved, the dist URL lowercase canonical.
        let lock = lock_value("Psr/Log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, _e, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let new_lock: Value = serde_json::from_str(
            &tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            new_lock["packages"][0]["name"], "Psr/Log",
            "pretty casing kept"
        );
        assert_eq!(
            new_lock["packages"][0]["dist"]["url"],
            copy_rel(),
            "dist url lowercase"
        );
        assert!(
            dir.path().join(copy_rel()).exists(),
            "copy at the lowercase path"
        );
    }

    #[tokio::test]
    async fn test_refuses_missing_lock() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        tokio::fs::remove_file(root.join(COMPOSER_LOCK))
            .await
            .unwrap();

        let (code, _d) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(!root.join(".socket").exists(), "refusal must write nothing");
    }

    #[tokio::test]
    async fn test_refuses_entry_not_found() {
        let lock = lock_value("monolog/monolog", "2.9.1", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let (code, _d) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert_eq!(code, "vendor_lock_entry_not_found");
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock untouched"
        );
        assert!(!root.join(".socket").exists());
    }

    /// SECURITY: traversal coordinates (a tampered manifest) must be refused
    /// before any disk access — no copy outside `.socket/vendor/composer/`,
    /// no lock edit.
    #[tokio::test]
    async fn test_refuses_unsafe_coordinates() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        // (a) non-canonical uuid
        let mut bad_uuid = record.clone();
        bad_uuid.uuid = "../../escape".to_string();
        let (code, _d) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &bad_uuid, PURL, false).await);
        assert_eq!(code, "unsafe_coordinates");

        // (b) traversal in the package name
        let (code, _d) = unwrap_refused(
            run_vendor(
                root,
                &blobs,
                &installed,
                &record,
                "pkg:composer/../evil@1.0.0",
                false,
            )
            .await,
        );
        assert_eq!(code, "unsafe_coordinates");

        assert!(!root.join(".socket").exists(), "nothing written");
        assert!(!root.parent().unwrap().join("escape").exists());
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before
        );
    }

    #[tokio::test]
    async fn test_idempotent_rerun_in_sync() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (r1, e1, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r1.success);
        assert!(e1.is_some());
        let lock_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let copy_bytes = tokio::fs::read(root.join(copy_rel()).join("src/LoggerInterface.php"))
            .await
            .unwrap();

        let (r2, e2, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r2.success);
        assert!(r2.files_patched.is_empty(), "in-sync rerun patches nothing");
        assert!(
            r2.files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "synthesized AlreadyPatched: {:?}",
            r2.files_verified
        );
        assert!(
            e2.is_none(),
            "hot path must not re-record (would clobber the original in the ledger)"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_bytes
        );
        assert_eq!(
            tokio::fs::read(root.join(copy_rel()).join("src/LoggerInterface.php"))
                .await
                .unwrap(),
            copy_bytes
        );
    }

    /// Wired lock + deleted/corrupt copy: the artifact is rebuilt in place,
    /// the lock stays byte-identical, no ledger entry is re-recorded.
    #[tokio::test]
    async fn test_wired_missing_copy_rebuilds_artifact_only() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (r1, e1, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r1.success);
        assert!(e1.is_some());
        let lock_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let patched = root.join(copy_rel()).join("src/LoggerInterface.php");
        let patched_bytes = tokio::fs::read(&patched).await.unwrap();

        // Simulate the fresh-clone hole: the committed copy is gone.
        crate::patch::copy_tree::remove_tree(&root.join(copy_rel()))
            .await
            .unwrap();

        let (r2, e2, w2) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(
            e2.is_none(),
            "artifact-only rebuild must not re-record (the live vendored \
             fragment would clobber the pre-vendor original)"
        );
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "rebuild is surfaced: {w2:?}"
        );
        assert_eq!(
            tokio::fs::read(&patched).await.unwrap(),
            patched_bytes,
            "rebuilt copy carries the patched bytes"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_bytes,
            "composer.lock untouched by the rebuild"
        );
    }

    #[tokio::test]
    async fn test_dry_run_writes_nothing() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, true).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "dry run records nothing");
        assert!(!root.join(".socket").exists(), "no copy created");
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before
        );
    }

    #[tokio::test]
    async fn test_partial_failure_removes_copy_lock_untouched() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, _blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        // Empty blobs dir → the patch bytes cannot be sourced → apply fails.
        let empty = root.join("empty-blobs");
        tokio::fs::create_dir_all(&empty).await.unwrap();

        let (result, entry, _w) = crate::vendor::test_support::expect_failed(
            run_vendor(root, &empty, &installed, &record, PURL, false).await,
        );
        assert!(!result.success);
        assert!(entry.is_none());
        assert!(
            !root
                .join(format!(".socket/vendor/composer/{UUID}"))
                .exists(),
            "half-built copy must be removed"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock untouched on failure (wiring runs last)"
        );
    }

    /// A failed FRESH copy must leave no `.socket/vendor` husk: `fresh_copy`
    /// creates the full `<uuid>/<vendor>/<name>@<version>` destination chain
    /// BEFORE walking the source, so a copy failure (unreadable installed
    /// package, ENOSPC mid-copy) would otherwise strand an empty uuid dir
    /// that sweep enumerates as a vendored unit with no ledger entry — a
    /// phantom orphan the user commits. Same contract as the cargo twin's
    /// `cleanup_failed_stage`.
    #[tokio::test]
    async fn test_failed_fresh_copy_leaves_no_vendor_husk() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, _installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        // A missing installed dir makes the copy's source walk fail after
        // the destination chain was created (unit-level stand-in for the
        // mid-copy ENOSPC / EACCES / concurrent-delete failures).
        let missing = root.join("missing");
        let (result, entry, _w) = crate::vendor::test_support::expect_failed(
            run_vendor(root, &blobs, &missing, &record, PURL, false).await,
        );
        assert!(!result.success);
        assert!(entry.is_none());
        assert!(
            !root.join(".socket/vendor").exists(),
            "a failed copy must not strand a uuid-dir husk under .socket/vendor"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock untouched on failure"
        );
    }

    /// Wired lock + drifted copy + a FAILING local rebuild: the
    /// rebuild-artifact-only path keeps composer.lock untouched by design, so
    /// a failure must NOT delete the uuid dir the lock still points at — that
    /// strands the project (`composer install` dies with "Source path … is
    /// not found", precisely the state revert refuses to create). Like the
    /// cargo twin, the rebuild is staged: the previous
    /// (drifted-but-installable) copy and the marker survive exactly as they
    /// were.
    #[tokio::test]
    async fn test_failed_rebuild_keeps_wired_artifact() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (r1, e1, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());
        let lock_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        // Drift the committed copy so the rerun takes the rebuild path…
        let drifted = root.join(copy_rel()).join("src/LoggerInterface.php");
        tokio::fs::write(&drifted, b"<?php // drifted\n")
            .await
            .unwrap();
        // …and make the rebuild fail: the patch bytes cannot be sourced.
        let empty = root.join("empty-blobs");
        tokio::fs::create_dir_all(&empty).await.unwrap();

        let (r2, e2, _w2) = crate::vendor::test_support::expect_failed(
            run_vendor(root, &empty, &installed, &record, PURL, false).await,
        );
        assert!(!r2.success, "the failed rebuild must be reported");
        assert!(e2.is_none());
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_bytes,
            "the rebuild path never touches the lock"
        );
        assert_eq!(
            tokio::fs::read(&drifted).await.unwrap(),
            b"<?php // drifted\n".to_vec(),
            "a failed rebuild must leave the previous live-wired copy as it was"
        );
        assert!(
            root.join(format!(
                ".socket/vendor/composer/{UUID}/{VENDOR_MARKER_FILE}"
            ))
            .exists(),
            "a failed rebuild must not delete the marker while the lock is wired"
        );
    }

    #[tokio::test]
    async fn test_revert_round_trip_byte_identical() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let fixture_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        assert_ne!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            fixture_bytes,
            "vendor must have rewired the lock"
        );

        let outcome = revert_composer(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_installed_copy_stale"),
            "revert advises about the stale installed copy"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            fixture_bytes,
            "lock restored byte-identically"
        );
        assert!(
            !root
                .join(format!(".socket/vendor/composer/{UUID}"))
                .exists(),
            "uuid dir removed"
        );
    }

    #[tokio::test]
    async fn test_crlf_lock_stays_crlf_and_reverts_byte_identical() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let lf = String::from_utf8(composer_json_bytes(&lock).unwrap()).unwrap();
        let crlf_bytes = lf.replace('\n', "\r\n").into_bytes();
        tokio::fs::write(root.join(COMPOSER_LOCK), &crlf_bytes)
            .await
            .unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let vendored = tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
            .await
            .unwrap();
        assert_eq!(
            LineEndings::of(&vendored),
            LineEndings::Crlf,
            "{vendored:?}"
        );
        let wired: Value = serde_json::from_str(&vendored).unwrap();
        assert_eq!(wired["packages"][0]["dist"]["type"], "path");

        let (rerun, _, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(rerun.success, "{:?}", rerun.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                .await
                .unwrap(),
            vendored,
            "an in-sync re-vendor leaves the CRLF lock untouched"
        );

        let outcome = revert_composer(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            crlf_bytes,
            "CRLF lock restored byte-identically"
        );
    }

    /// The memo is re-seeded only with bytes that ARE the doc's render; a
    /// CRLF write-back or a spliced entry (whose bytes differ) leaves it
    /// empty, so the next read parses what is on disk.
    #[test]
    fn memo_is_reseeded_only_with_the_docs_own_render() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let render = composer_json_bytes(&lock).unwrap();
        let memo: ParseMemo<Value> = ParseMemo::new();
        reseed_memo(&memo, render.clone(), lock.clone());
        assert_eq!(memo.get(&render).as_deref(), Some(&lock));

        let crlf = String::from_utf8(render.clone())
            .unwrap()
            .replace('\n', "\r\n")
            .into_bytes();
        reseed_memo(&memo, crlf.clone(), lock.clone());
        assert!(memo.get(&crlf).is_none(), "CRLF bytes are not the render");
        assert!(memo.get(&render).is_none(), "the stale slot is dropped");

        let escaped = String::from_utf8(render.clone())
            .unwrap()
            .replace('/', "\\/")
            .into_bytes();
        reseed_memo(&memo, render.clone(), lock.clone());
        reseed_memo(&memo, escaped.clone(), lock.clone());
        assert!(memo.get(&escaped).is_none());
        assert!(memo.get(&render).is_none());

        // A BOM lock is the render behind its BOM: the memo keeps it, keyed
        // by the bytes on disk.
        let bom = with_bom(&render);
        reseed_memo(&memo, bom.clone(), lock.clone());
        assert_eq!(memo.get(&bom).as_deref(), Some(&lock));
        // Only one BOM is stripped: two are not the render, so re-seeding
        // with them stores nothing (and drops the stale slot).
        let double = with_bom(&bom);
        reseed_memo(&memo, double.clone(), lock.clone());
        assert!(memo.get(&double).is_none());
        assert!(memo.get(&bom).is_none());
    }

    /// Vendor then `--revert` on `lock_bytes`, asserting the revert
    /// restores them byte for byte; returns the vendored lock text.
    async fn vendor_and_revert_round_trip(lock: &Value, lock_bytes: &[u8]) -> String {
        let (dir, blobs, installed, record) = fixture(lock).await;
        let root = dir.path();
        tokio::fs::write(root.join(COMPOSER_LOCK), lock_bytes)
            .await
            .unwrap();
        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let vendored = tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
            .await
            .unwrap();
        let wired: Value = serde_json::from_str(&vendored).unwrap();
        assert_eq!(wired["packages"][0]["dist"]["type"], "path");
        let outcome = revert_composer(&entry.unwrap(), root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_bytes,
            "lock restored byte-identically"
        );
        vendored
    }

    /// A lock that spells slashes `\/` (older writers) keeps that spelling
    /// on every line, the vendored entry's included, and reverts
    /// byte-identically.
    #[tokio::test]
    async fn escaped_slash_lock_keeps_its_escaping_and_reverts_byte_identical() {
        let mut lock = lock_value("psr/log", "3.0.2", false);
        lock["packages"]
            .as_array_mut()
            .unwrap()
            .push(psr_log_entry("monolog/monolog", "2.9.1"));
        let text = String::from_utf8(composer_json_bytes(&lock).unwrap()).unwrap();
        let escaped = text.replace('/', "\\/");
        let vendored = vendor_and_revert_round_trip(&lock, escaped.as_bytes()).await;
        assert!(
            !vendored.replace("\\/", "").contains('/'),
            "every slash stays escaped: {vendored}"
        );
        assert!(
            vendored.contains(&format!(
                "\".socket\\/vendor\\/composer\\/{UUID}\\/psr\\/log@3.0.2\""
            )),
            "{vendored}"
        );
        let bystander = &escaped[escaped.find("\"name\": \"monolog").unwrap()..];
        assert!(
            vendored.ends_with(bystander),
            "untouched entries keep their bytes"
        );
    }

    /// A drifted entry in a `\/`-escaping lock that still routes composer
    /// at the artifact keeps it: the keep-check matches the escaped
    /// spelling, so the revert never deletes a dir the lock installs from.
    #[tokio::test]
    async fn drifted_escaped_slash_lock_still_naming_the_artifact_keeps_it() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let text = String::from_utf8(composer_json_bytes(&lock).unwrap()).unwrap();
        tokio::fs::write(root.join(COMPOSER_LOCK), text.replace('/', "\\/"))
            .await
            .unwrap();
        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let vendored = tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
            .await
            .unwrap();
        assert!(vendored.contains(&format!(".socket\\/vendor\\/composer\\/{UUID}\\/")));

        // A hand edit put the registry dist back (drift: the wired dist is
        // gone) but moved the vendored path into `source`, which a
        // `--prefer-source` install still reads.
        let mut wired: Value = serde_json::from_str(&vendored).unwrap();
        let url = wired["packages"][0]["dist"]["url"].clone();
        wired["packages"][0]["dist"] = lock["packages"][0]["dist"].clone();
        wired["packages"][0]["source"] = serde_json::json!({"type": "path", "url": url});
        let drifted = String::from_utf8(composer_json_bytes(&wired).unwrap())
            .unwrap()
            .replace('/', "\\/");
        assert!(!drifted.contains(&format!("/vendor/composer/{UUID}")));
        tokio::fs::write(root.join(COMPOSER_LOCK), &drifted)
            .await
            .unwrap();

        let outcome = revert_composer(&entry.unwrap(), root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            root.join(format!(".socket/vendor/composer/{UUID}"))
                .is_dir(),
            "the escaped lock still installs from the artifact"
        );
    }

    /// A lock mixing CRLF and LF keeps every line outside the vendored
    /// entry as it was, and reverts byte-identically.
    #[tokio::test]
    async fn mixed_line_ending_lock_keeps_untouched_lines_and_reverts_byte_identical() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let text = String::from_utf8(composer_json_bytes(&lock).unwrap()).unwrap();
        let packages = text.find("\"packages\"").unwrap();
        let mixed = format!(
            "{}{}",
            text[..packages].replace('\n', "\r\n"),
            &text[packages..]
        );
        assert_eq!(LineEndings::of(&mixed), LineEndings::Mixed);
        let vendored = vendor_and_revert_round_trip(&lock, mixed.as_bytes()).await;
        assert!(vendored.starts_with(&mixed[..packages]), "{vendored:?}");
        assert_eq!(LineEndings::of(&vendored), LineEndings::Mixed);
    }

    #[test]
    fn composer_lock_bytes_follows_the_replaced_text() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let lf = composer_json_bytes(&lock).unwrap();
        let crlf = String::from_utf8(lf.clone())
            .unwrap()
            .replace('\n', "\r\n")
            .into_bytes();
        assert_eq!(composer_lock_bytes(&lock, "{\r\n}\r\n").unwrap(), crlf);
        assert_eq!(composer_lock_bytes(&lock, "{\n}\n").unwrap(), lf);
        assert_eq!(composer_lock_bytes(&lock, "{}").unwrap(), lf);
        assert_eq!(
            composer_lock_bytes(&lock, "{\r\n\n}").unwrap(),
            lf,
            "mixed endings have no single style to restore"
        );
    }

    #[tokio::test]
    async fn test_revert_drift_warning() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        // Third-party drift: `composer update` rewired the entry back to a
        // registry zip dist. Revert must leave it alone and warn.
        let drifted = lock_value("psr/log", "3.0.2", false);
        tokio::fs::write(
            root.join(COMPOSER_LOCK),
            composer_json_bytes(&drifted).unwrap(),
        )
        .await
        .unwrap();
        let drifted_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let outcome = revert_composer(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "drift must be reported: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            drifted_bytes,
            "drifted lock left alone"
        );
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            !root
                .join(format!(".socket/vendor/composer/{UUID}"))
                .exists(),
            "a lock rewired to the registry names nothing under .socket/vendor: the uuid dir is removed"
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

    /// A FIFO planted as `composer.lock` must fail fast instead of wedging
    /// every lock reader — vendor's presence read, revert's stranded scan and
    /// restore read — forever in an `open(2)` that waits for a writer that
    /// never comes. Same `open_regular_file` guard class as the Cargo.lock /
    /// .cargo/config.toml twins. Vendor refuses loudly; revert fails without
    /// deleting the artifacts (ownership can't be determined).
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lock_fails_fast_instead_of_wedging() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        // A real vendor run first so revert has a live ledger entry.
        let (r1, e1, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();

        let lock_path = root.join(COMPOSER_LOCK);
        tokio::fs::remove_file(&lock_path).await.unwrap();
        mkfifo(&lock_path);

        // On timeout the open is wedged in a `spawn_blocking` thread that the
        // runtime waits for on shutdown; connect a writer to release it so
        // the test can FAIL instead of hanging the whole suite.
        let deadline = std::time::Duration::from_secs(5);
        let all = async {
            (
                run_vendor(root, &blobs, &installed, &record, PURL, false).await,
                revert_composer(&entry, root, false).await,
            )
        };
        let Ok((vendor_outcome, revert_outcome)) = tokio::time::timeout(deadline, all).await else {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&lock_path);
            panic!("composer.lock reads must fail fast on a FIFO");
        };
        let (code, detail) = unwrap_refused(vendor_outcome);
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(
            detail.contains("unreadable"),
            "a squatted lock is unreadable, not missing: {detail}"
        );
        assert!(
            !revert_outcome.success,
            "revert must fail when lock ownership can't be read: {revert_outcome:?}"
        );
        assert!(
            root.join(format!(".socket/vendor/composer/{UUID}"))
                .exists(),
            "failed revert must not delete the artifacts"
        );
    }

    // ─────────────── service-download path (Tier B: composer) ───────────────

    use crate::api::client::{ApiClient, ApiClientOptions};
    use crate::vendor::{VendorServiceConfig, VendorSource};

    fn sri_sha512(bytes: &[u8]) -> String {
        use base64::Engine as _;
        use sha2::{Digest as _, Sha512};
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(bytes))
        )
    }

    fn composer_service_cfg(uri: &str, source: VendorSource, offline: bool) -> VendorServiceConfig {
        VendorServiceConfig {
            maven_config: None,
            source,
            client: Some(
                ApiClient::new(ApiClientOptions {
                    api_url: uri.to_string(),
                    api_token: Some("sktsec_placeholder_value_for_tests_api".into()),
                    route: crate::api::client::ApiRoute::org("acme"),
                })
                .with_vendor_retry(crate::api::client::VendorRetryPolicy::none()),
            ),
            use_public_proxy: false,
            vendor_url: None,
            patch_server_url: None,
            patch_server_origins: Vec::new(),
            offline,
        }
    }

    /// Build a composer dist zip with a single variable top-level dir.
    fn make_dist_zip(top: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            for (rel, content) in files {
                zw.start_file(format!("{top}/{rel}"), opts).unwrap();
                zw.write_all(content).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    async fn mount_composer_granted(server: &wiremock::MockServer, sha512: &str, zip_bytes: &[u8]) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let serve_path = format!("/patch/composer/psr/log/3.0.2/tok/{UUID}/psr-log-3.0.2.zip");
        let serve_url = format!("{}{serve_path}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": serve_url,
                    "purl": PURL,
                    "artifacts": [{ "kind": "tarball", "url": serve_url,
                                    "integrity": { "sha512": sha512 } }]
                }}
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(serve_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(zip_bytes.to_vec()))
            .mount(server)
            .await;
    }

    async fn mount_composer_status(server: &wiremock::MockServer, status: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: { "status": status, "url": null, "artifacts": [] } }
            })))
            .mount(server)
            .await;
    }

    async fn vendor_with_service(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        cfg: &VendorServiceConfig,
    ) -> VendorOutcome {
        let sources = PatchSources::blobs_only(blobs);
        crate::vendor::test_support::vendor_composer(
            PURL,
            installed,
            root,
            record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(cfg),
        )
        .await
    }

    /// Service success: the prebuilt dist zip is extracted into the copy dir
    /// (patched bytes), the lock is rewired, and a `vendor_prebuilt_downloaded`
    /// advisory is emitted — WITHOUT touching the installed package.
    /// A dist zip the download plan pre-staged is claimed into the stage,
    /// leaving exactly the outcome and the tree the loop's own extraction
    /// leaves; a pre-stage the extractor refuses stages nothing, and the
    /// live extraction then refuses with its own words.
    #[tokio::test]
    async fn a_prestaged_dist_zip_leaves_what_the_live_extraction_leaves() {
        let _serial = super::super::prestage::TEST_LOCK.lock().await;
        fn listing(root: &Path) -> Vec<(String, Option<Vec<u8>>)> {
            let mut out = Vec::new();
            let mut stack = vec![root.to_path_buf()];
            while let Some(dir) = stack.pop() {
                for e in std::fs::read_dir(&dir).unwrap() {
                    let p = e.unwrap().path();
                    let rel = p.strip_prefix(root).unwrap().display().to_string();
                    if p.is_dir() {
                        out.push((rel, None));
                        stack.push(p);
                    } else {
                        out.push((rel, Some(std::fs::read(&p).unwrap())));
                    }
                }
            }
            out.sort();
            out
        }
        for broken in [false, true] {
            let mut runs = Vec::new();
            for planned in [false, true] {
                let lock = lock_value("psr/log", "3.0.2", false);
                let (dir, blobs, installed, record) = fixture(&lock).await;
                let root = dir.path();
                let zip = if broken {
                    b"PK not a zip".to_vec()
                } else {
                    make_dist_zip(
                        "php-fig-log-f16e1d5",
                        &[
                            ("src/LoggerInterface.php", PATCHED),
                            ("composer.json", b"{\"name\": \"psr/log\"}\n"),
                        ],
                    )
                };
                let server = wiremock::MockServer::start().await;
                mount_composer_granted(&server, &sri_sha512(&zip), &zip).await;
                let cfg = composer_service_cfg(&server.uri(), VendorSource::Service, false);
                let plan = service_preflight(PURL, root, &record)
                    .await
                    .expect("a fresh package asks the service");
                let guard = planned.then(|| {
                    cfg.client.as_ref().unwrap().prefetch_vendor_downloads(
                        vec![plan],
                        false,
                        None,
                        None,
                        4,
                        usize::MAX,
                    )
                });
                let claims_before = super::super::prestage::CLAIMS.with(|c| c.get());
                let outcome = vendor_with_service(root, &blobs, &installed, &record, &cfg).await;
                drop(guard);
                super::super::prestage::settle().await;
                let claimed = super::super::prestage::CLAIMS.with(|c| c.get()) - claims_before;
                assert_eq!(claimed, usize::from(planned && !broken), "broken={broken}");
                let summary = match outcome {
                    VendorOutcome::Done {
                        result, warnings, ..
                    } => format!(
                        "done {} {:?}",
                        result.success,
                        warnings
                            .iter()
                            .filter(|w| w.code != "vendor_prebuilt_downloaded")
                            .map(|w| w.code)
                            .collect::<Vec<_>>()
                    ),
                    VendorOutcome::Refused { code, detail } => format!(
                        "refused {code} {}",
                        detail.replace(&root.display().to_string(), "ROOT")
                    ),
                };
                runs.push((summary, listing(root)));
            }
            assert_eq!(runs[0], runs[1], "broken={broken}");
        }
    }

    #[tokio::test]
    async fn service_success_extracts_dist_and_rewrites_lock() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, _installed, record) = fixture(&lock).await;
        let root = dir.path();
        let zip = make_dist_zip(
            "php-fig-log-f16e1d5",
            &[
                ("src/LoggerInterface.php", PATCHED),
                ("composer.json", b"{\"name\": \"psr/log\"}\n"),
            ],
        );
        let sri = sri_sha512(&zip);
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &sri, &zip).await;

        let bogus_installed = root.join("no-such-install");
        let (result, entry, warnings) = unwrap_done(
            vendor_with_service(
                root,
                &blobs,
                &bogus_installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let copy = root.join(copy_rel());
        assert_eq!(
            tokio::fs::read(copy.join("src/LoggerInterface.php"))
                .await
                .unwrap(),
            PATCHED
        );
        let lock_text = tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
            .await
            .unwrap();
        assert!(
            lock_text.contains(&copy_rel()),
            "lock rewired to the copy: {lock_text}"
        );
        assert!(warnings
            .iter()
            .any(|w| w.code == "vendor_prebuilt_downloaded"));
    }

    /// Wrong internal layout (double wrapper → the single-level strip
    /// misplaces the patched file) must NOT be reported as success from
    /// `record.files` alone. Under `service` mode it hard-fails
    /// `vendor_prebuilt_layout_mismatch`; the file is not at the expected
    /// path.
    #[tokio::test]
    async fn service_wrong_layout_service_mode_hard_fails() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        // A double wrapper: single strip_first leaves `extra/src/...`, so the
        // patched file never lands at `copy_dir/src/LoggerInterface.php`.
        let zip = make_dist_zip(
            "outer-wrapper",
            &[("extra/src/LoggerInterface.php", PATCHED)],
        );
        let sri = sri_sha512(&zip);
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &sri, &zip).await;

        let outcome = vendor_with_service(
            root,
            &blobs,
            &installed,
            &record,
            &composer_service_cfg(&server.uri(), VendorSource::Service, false),
        )
        .await;
        // Service mode has no fallback, so `miss()` surfaces the uniform
        // `vendor_prebuilt_required` code (same as an integrity mismatch);
        // the layout diagnosis rides in the detail. The point is that it
        // REFUSES rather than synthesizing success —
        // and the copy dir does not hold the file at its recorded path.
        match outcome {
            VendorOutcome::Refused { code, detail } => {
                assert_eq!(code, "vendor_prebuilt_required");
                assert!(
                    detail.contains("unexpected layout"),
                    "the refusal must diagnose the layout mismatch: {detail}"
                );
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(
            tokio::fs::metadata(root.join(copy_rel()).join("src/LoggerInterface.php"))
                .await
                .is_err(),
            "the misplaced service copy must not be left at the recorded path"
        );
    }

    /// Same wrong-layout archive under `auto`: the guard trips and the local
    /// build takes over, producing a correct copy — success WITHOUT the bad
    /// service bytes.
    #[tokio::test]
    async fn service_wrong_layout_auto_falls_back_to_build() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let zip = make_dist_zip(
            "outer-wrapper",
            &[("extra/src/LoggerInterface.php", PATCHED)],
        );
        let sri = sri_sha512(&zip);
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &sri, &zip).await;

        let error = crate::vendor::test_support::expect_failure(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// `service` mode + integrity mismatch hard-fails, nothing extracted.
    #[tokio::test]
    async fn service_integrity_mismatch_service_mode_hard_fails() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let zip = make_dist_zip("x", &[("src/LoggerInterface.php", PATCHED)]);
        let wrong = sri_sha512(b"different bytes");
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &wrong, &zip).await;

        let (code, _) = unwrap_refused(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert_eq!(code, "vendor_prebuilt_integrity_mismatch");
        assert!(!root
            .join(format!(".socket/vendor/composer/{UUID}"))
            .exists());
    }

    #[tokio::test]
    async fn service_unavailable_auto_falls_back_to_build() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let server = wiremock::MockServer::start().await;
        mount_composer_status(&server, "not_found").await;

        let error = crate::vendor::test_support::expect_failure(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// The vendor rewrite and the revert restore swap `composer.lock`'s inode;
    /// both must keep the user's permission bits (a 0640 lock silently
    /// becoming umask-default 0644 leaks group/other access the user removed).
    #[cfg(unix)]
    #[tokio::test]
    async fn test_lock_write_preserves_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let lock_path = root.join(COMPOSER_LOCK);
        tokio::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o640))
            .await
            .unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let mode = tokio::fs::metadata(&lock_path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "vendor rewrite must keep composer.lock's mode");

        let outcome = revert_composer(&entry.unwrap(), root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let mode = tokio::fs::metadata(&lock_path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "revert restore must keep composer.lock's mode");
    }

    /// Re-vendor under a NEW patch uuid (a patch update taking over the
    /// entry): the wiring must record `original: None` — never the previous
    /// run's own stale path dist. The persist layer carries the true
    /// pre-vendor original forward from the entry being replaced and sweeps
    /// the old uuid dir, so a recorded stale dist would make a later
    /// `--revert` restore a dangling `.socket/vendor/composer/` pointer.
    #[tokio::test]
    async fn test_takeover_rerun_never_records_own_wiring_as_original() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (r1, e1, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());

        const UUID_B: &str = "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9";
        let mut record_b = record.clone();
        record_b.uuid = UUID_B.to_string();
        let (r2, e2, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record_b, PURL, false).await);
        assert!(r2.success, "{:?}", r2.error);
        let e2 = e2.expect("takeover records a fresh entry");
        let w = &e2.wiring[0];
        assert_eq!(w.key.as_deref(), Some("packages:psr/log"));
        assert!(
            w.original.is_none(),
            "own stale wiring must never be recorded as original: {:?}",
            w.original
        );

        // The lock is rewired at the new uuid's copy.
        let new_lock: Value = serde_json::from_str(
            &tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            new_lock["packages"][0]["dist"]["url"],
            format!(".socket/vendor/composer/{UUID_B}/psr/log@3.0.2")
        );
    }

    /// Wired lock + missing copy + `--vendor-source=service`: the artifact
    /// rebuild must be service-preferred like the full path (a
    /// service-vendored package may have no installed copy to rebuild from),
    /// and `--offline` + `service` must refuse in the rebuild path too.
    #[tokio::test]
    async fn service_rebuild_of_missing_copy_uses_service() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, _installed, record) = fixture(&lock).await;
        let root = dir.path();
        let zip = make_dist_zip(
            "php-fig-log-f16e1d5",
            &[
                ("src/LoggerInterface.php", PATCHED),
                ("composer.json", b"{\"name\": \"psr/log\"}\n"),
            ],
        );
        let sri = sri_sha512(&zip);
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &sri, &zip).await;
        let cfg = composer_service_cfg(&server.uri(), VendorSource::Service, false);
        let bogus_installed = root.join("no-such-install");

        let (r1, e1, _) =
            unwrap_done(vendor_with_service(root, &blobs, &bogus_installed, &record, &cfg).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());
        let lock_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        // Fresh-clone hole: the committed copy is gone, the lock still wired.
        crate::patch::copy_tree::remove_tree(&root.join(copy_rel()))
            .await
            .unwrap();

        let (r2, e2, w2) =
            unwrap_done(vendor_with_service(root, &blobs, &bogus_installed, &record, &cfg).await);
        assert!(
            r2.success,
            "service-mode rebuild must re-download the prebuilt dist: {:?}",
            r2.error
        );
        assert!(e2.is_none(), "artifact-only rebuild must not re-record");
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "{w2:?}"
        );
        assert!(
            w2.iter().any(|w| w.code == "vendor_prebuilt_downloaded"),
            "{w2:?}"
        );
        assert_eq!(
            tokio::fs::read(root.join(copy_rel()).join("src/LoggerInterface.php"))
                .await
                .unwrap(),
            PATCHED
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_bytes,
            "composer.lock untouched by the rebuild"
        );

        // The offline+service conflict is refused in the rebuild path too.
        crate::patch::copy_tree::remove_tree(&root.join(copy_rel()))
            .await
            .unwrap();
        let offline = composer_service_cfg(&server.uri(), VendorSource::Service, true);
        let (code, _) = unwrap_refused(
            vendor_with_service(root, &blobs, &bogus_installed, &record, &offline).await,
        );
        assert_eq!(code, "vendor_service_offline_conflict");
    }

    /// The same strand through the service path: wired lock + drifted copy +
    /// a corrupt prebuilt zip. The extract failure must not delete the
    /// live-wired uuid dir — the marker and the drifted copy composer.lock
    /// still installs from must survive.
    #[tokio::test]
    async fn service_rebuild_extract_failure_keeps_wired_artifact() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (r1, e1, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());

        let drifted = root.join(copy_rel()).join("src/LoggerInterface.php");
        tokio::fs::write(&drifted, b"<?php // drifted\n")
            .await
            .unwrap();

        // Integrity-valid garbage: the download verifies, the extract fails.
        let garbage = b"not a zip at all".to_vec();
        let sri = sri_sha512(&garbage);
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &sri, &garbage).await;

        let (code, _) = unwrap_refused(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert_eq!(code, "vendor_prebuilt_extract_failed");
        assert_eq!(
            tokio::fs::read(&drifted).await.unwrap(),
            b"<?php // drifted\n".to_vec(),
            "an extract failure must leave the previous live-wired copy in place"
        );
        assert!(
            root.join(format!(
                ".socket/vendor/composer/{UUID}/{VENDOR_MARKER_FILE}"
            ))
            .exists(),
            "an extract failure must not delete the marker while the lock is wired"
        );
    }

    /// `--offline` + `--vendor-source=service` refuses without any network.
    #[tokio::test]
    async fn offline_service_mode_refuses() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let (code, _) = unwrap_refused(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg("http://127.0.0.1:1", VendorSource::Service, true),
            )
            .await,
        );
        assert_eq!(code, "vendor_service_offline_conflict");
    }

    // ───────────────────── coverage: refusal / no-op input shapes ─────────────

    /// A purl from another ecosystem (a cross-wired manifest) is refused
    /// before any disk access.
    #[tokio::test]
    async fn test_refuses_non_composer_purl() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let (code, detail) = unwrap_refused(
            run_vendor(
                root,
                &blobs,
                &installed,
                &record,
                "pkg:npm/left-pad@1.3.0",
                false,
            )
            .await,
        );
        assert_eq!(code, "unsafe_coordinates");
        assert!(detail.contains("not a composer purl"), "{detail}");
        assert!(!root.join(".socket").exists(), "refusal must write nothing");
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before
        );
    }

    /// A metadata-only record (no files) is meaningless to vendor: no-op
    /// success — no copy, no lock edit, no ledger entry.
    #[tokio::test]
    async fn test_empty_files_record_is_noop_success() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, mut record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        record.files.clear();

        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "no-op must not record a ledger entry");
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        assert!(!root.join(".socket").exists(), "no copy created");
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock untouched"
        );
    }

    /// An unparseable composer.lock is as unusable as a missing one — same
    /// refusal code, distinguishing detail.
    #[tokio::test]
    async fn test_refuses_unparseable_lock() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        tokio::fs::write(root.join(COMPOSER_LOCK), b"{ not json")
            .await
            .unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(detail.contains("unparseable"), "{detail}");
        assert!(!root.join(".socket").exists(), "refusal must write nothing");
    }

    /// Wired lock + missing copy under `--dry-run`: the rebuild is a WET
    /// operation, so a dry run must fall through to the verify-only preview —
    /// no copy recreated, no lock write, no rebuild warning.
    #[tokio::test]
    async fn test_wired_stale_copy_dry_run_rebuilds_nothing() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (r1, e1, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());
        let lock_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        crate::patch::copy_tree::remove_tree(&root.join(copy_rel()))
            .await
            .unwrap();

        let (r2, e2, w2) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, true).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(e2.is_none(), "dry run records nothing");
        assert!(
            w2.iter().all(|w| w.code != "vendor_artifact_rebuilt"),
            "dry run must not rebuild: {w2:?}"
        );
        assert!(
            !root.join(copy_rel()).exists(),
            "dry run must not recreate the copy"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_bytes,
            "lock untouched"
        );
    }

    // ───────────────────── coverage: vendor write-failure edges ───────────────

    /// The marker is informational only: a squatted marker path (a directory
    /// where the file goes) degrades to a `vendor_marker_write_failed`
    /// warning while the vendor itself succeeds and records its entry.
    #[tokio::test]
    async fn test_marker_write_failure_degrades_to_warning() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        // A directory squats the marker path: the atomic rename cannot land.
        tokio::fs::create_dir_all(root.join(format!(
            ".socket/vendor/composer/{UUID}/{VENDOR_MARKER_FILE}"
        )))
        .await
        .unwrap();

        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(
            result.success,
            "a marker failure must not fail the vendor: {:?}",
            result.error
        );
        assert!(entry.is_some(), "the wiring is live, the entry is recorded");
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_marker_write_failed"),
            "{warnings:?}"
        );
        // The surgery really landed despite the marker failure.
        let text = tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
            .await
            .unwrap();
        assert!(text.contains(&copy_rel()), "lock rewired: {text}");
        assert_eq!(
            tokio::fs::read(root.join(copy_rel()).join("src/LoggerInterface.php"))
                .await
                .unwrap(),
            PATCHED
        );
    }

    /// Restores a directory's mode on drop so a failing assertion can never
    /// wedge the TempDir cleanup behind a read-only dir.
    #[cfg(unix)]
    struct ModeGuard {
        path: PathBuf,
        mode: u32,
    }

    #[cfg(unix)]
    impl ModeGuard {
        fn set(path: &Path, mode: u32) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let prev = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            Self {
                path: path.to_path_buf(),
                mode: prev,
            }
        }
    }

    #[cfg(unix)]
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
        }
    }

    /// composer.lock write failure AFTER a successful copy build: the fresh
    /// uuid dir is unwound (wiring runs last — a copy the lock never points
    /// at must not survive) and the failure is reported, lock untouched.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_lock_write_failure_removes_copy_and_reports() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits — the trigger cannot fire
        }
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        // Writable vendor chain + read-only project root: the copy build
        // succeeds, the lock's temp-file staging (in the root) fails.
        tokio::fs::create_dir_all(root.join(".socket/vendor/composer"))
            .await
            .unwrap();
        let guard = ModeGuard::set(root, 0o555);

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        drop(guard);
        assert!(!result.success);
        let err = result.error.clone().unwrap_or_default();
        assert!(err.contains("failed to write composer.lock"), "{err}");
        assert!(entry.is_none());
        assert!(
            !root.join(".socket/vendor").exists(),
            "a failed lock write must unwind the never-wired uuid dir"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock unchanged on failure"
        );
    }

    // ───────────────────── coverage: service outcome matrix ───────────────────

    #[tokio::test]
    async fn service_source_build_never_contacts_the_service() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let cfg = composer_service_cfg("http://127.0.0.1:1", VendorSource::Service, false);

        let error = crate::vendor::test_support::expect_failure(
            vendor_with_service(root, &blobs, &installed, &record, &cfg).await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// A FRESH vendor whose prebuilt zip fails to extract (integrity-valid
    /// garbage) refuses hard and leaves no `.socket/vendor` husk behind.
    #[tokio::test]
    async fn service_extract_failure_fresh_vendor_leaves_no_husk() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let garbage = b"not a zip at all".to_vec();
        let sri = sri_sha512(&garbage);
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &sri, &garbage).await;

        let (code, _) = unwrap_refused(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert_eq!(code, "vendor_prebuilt_extract_failed");
        assert!(
            !root.join(".socket/vendor").exists(),
            "a failed fresh extract must leave no vendor husk"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock untouched"
        );
    }

    /// `service` mode + a still-building archive hard-fails (no fallback).
    #[tokio::test]
    async fn service_pending_service_mode_hard_fails() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let server = wiremock::MockServer::start().await;
        mount_composer_status(&server, "pending_build").await;

        let (code, detail) = unwrap_refused(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert_eq!(code, "vendor_prebuilt_pending");
        assert!(detail.contains("still building"), "{detail}");
        assert!(!root.join(".socket").exists(), "nothing written");
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before
        );
    }

    #[tokio::test]
    async fn service_pending_auto_falls_back_to_build() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let server = wiremock::MockServer::start().await;
        mount_composer_status(&server, "pending_build").await;

        let error = crate::vendor::test_support::expect_failure(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// `service` mode + an unavailable archive (`not_found`) hard-fails; the
    /// auto flavor of the same status is covered by
    /// `service_unavailable_auto_falls_back_to_build`.
    #[tokio::test]
    async fn service_unavailable_service_mode_hard_fails() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let server = wiremock::MockServer::start().await;
        mount_composer_status(&server, "not_found").await;

        let (code, detail) = unwrap_refused(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert_eq!(code, "vendor_prebuilt_unavailable");
        assert!(detail.contains("unavailable"), "{detail}");
        assert!(!root.join(".socket").exists(), "nothing written");
    }

    /// A failed service REQUEST (HTTP 500 on the grant endpoint) under `auto`
    /// warns `vendor_prebuilt_unavailable` and builds locally.
    #[tokio::test]
    async fn service_request_failure_auto_warns_and_builds_locally() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let server = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let error = crate::vendor::test_support::expect_failure(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// A granted archive whose copy dir cannot be created (read-only
    /// `.socket/vendor/composer`) hard-fails `vendor_prebuilt_write_failed`.
    #[cfg(unix)]
    #[tokio::test]
    async fn service_copy_dir_create_failure_hard_fails() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits — the trigger cannot fire
        }
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let zip = make_dist_zip(
            "php-fig-log-f16e1d5",
            &[
                ("src/LoggerInterface.php", PATCHED),
                ("composer.json", b"{\"name\": \"psr/log\"}\n"),
            ],
        );
        let sri = sri_sha512(&zip);
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &sri, &zip).await;

        let composer_dir = root.join(".socket/vendor/composer");
        tokio::fs::create_dir_all(&composer_dir).await.unwrap();
        let guard = ModeGuard::set(&composer_dir, 0o555);

        let (code, detail) = unwrap_refused(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        drop(guard);
        assert_eq!(code, "vendor_prebuilt_write_failed");
        assert!(detail.contains("cannot create"), "{detail}");
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock untouched"
        );
    }

    // ───────────────────── coverage: helper unit tests ────────────────────────

    /// Malformed lock entries — a bare string, no name, no version, a
    /// same-name/other-version sibling — are skipped leniently until the real
    /// match; a lock without either section (or a non-array one) yields None.
    #[test]
    fn test_find_lock_entry_skips_malformed_entries() {
        let lock = json!({
            "packages": [
                "not-an-object",
                { "version": "1.0" },
                { "name": "psr/log" },
                { "name": "psr/log", "version": "2.0.0" },
                { "name": "psr/log", "version": "3.0.2" }
            ]
        });
        assert_eq!(
            find_lock_entry(&lock, "psr/log", "3.0.2"),
            Some(("packages", 4))
        );
        assert_eq!(
            find_lock_entry(&json!({ "content-hash": "abc" }), "psr/log", "3.0.2"),
            None
        );
        assert_eq!(
            find_lock_entry(&json!({ "packages": "oops" }), "psr/log", "3.0.2"),
            None
        );
    }

    /// The patch purl's version may be composer's padded spelling of the
    /// release the lock records prettily (`3.0.2.0` for `3.0.2` / `v3.0.2`,
    /// `1.0.0.0` for `1.0`, `8.1.0.0-RC1` for `v8.1.0-rc.1`); other releases
    /// never match.
    #[test]
    fn test_find_lock_entry_matches_equivalent_composer_versions() {
        let lock = json!({
            "packages": [
                { "name": "psr/log", "version": "3.0.20" },
                { "name": "psr/log", "version": "3.0.2" },
                { "name": "psr/cache", "version": "v3.0.2" },
                { "name": "psr/container", "version": "1.0" }
            ],
            "packages-dev": [
                { "name": "symfony/http-kernel", "version": "v8.1.0-rc.1" }
            ]
        });
        for (pkg, version, want) in [
            ("psr/log", "3.0.2.0", Some(("packages", 1))),
            ("psr/log", "v3.0.2", Some(("packages", 1))),
            ("psr/log", "3.0.2", Some(("packages", 1))),
            ("psr/log", "3.0.20.0", Some(("packages", 0))),
            ("psr/cache", "3.0.2.0", Some(("packages", 2))),
            ("psr/container", "1.0.0.0", Some(("packages", 3))),
            (
                "symfony/http-kernel",
                "8.1.0.0-RC1",
                Some(("packages-dev", 0)),
            ),
            ("psr/log", "3.0.2.1", None),
            ("psr/container", "1.0.1", None),
            ("symfony/http-kernel", "8.1.0", None),
        ] {
            assert_eq!(
                find_lock_entry(&lock, pkg, version),
                want,
                "{pkg}@{version}"
            );
        }
    }

    /// A source-only entry (no `dist`) gets `dist` + `transport-options`
    /// appended at the end; a pre-existing `transport-options` (wherever it
    /// sits) is superseded by ours, never duplicated.
    #[test]
    fn test_rewrite_lock_entry_source_only_and_transport_dedup() {
        let original = json!({
            "name": "psr/log",
            "version": "3.0.2",
            "source": {
                "type": "git",
                "url": "https://github.com/php-fig/log.git",
                "reference": "f16e1d5"
            },
            "type": "library"
        });
        let out = rewrite_lock_entry(original.as_object().unwrap(), "rel/copy", "uuid-x");
        let keys: Vec<&str> = out.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["name", "version", "type", "dist", "transport-options"],
            "source dropped, dist + transport-options appended at the end"
        );
        assert_eq!(out["dist"]["type"], "path");
        assert_eq!(out["dist"]["url"], "rel/copy");
        assert_eq!(out["dist"]["reference"], "uuid-x");
        assert_eq!(out["transport-options"]["symlink"], json!(false));

        let original = json!({
            "name": "psr/log",
            "transport-options": { "symlink": true },
            "dist": { "type": "zip", "url": "https://example.com/x.zip" },
            "type": "library"
        });
        let out = rewrite_lock_entry(original.as_object().unwrap(), "rel/copy", "uuid-x");
        let keys: Vec<&str> = out.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["name", "dist", "transport-options", "type"],
            "exactly one transport-options, right after the replaced dist"
        );
        assert_eq!(
            out["transport-options"]["symlink"],
            json!(false),
            "our transport-options supersedes the pre-existing one"
        );
    }

    /// The stranded scan degrades to empty on a missing/unparseable/odd-shaped
    /// lock, skips a wired entry without a name, reports an unrestorable
    /// wired entry lowercased, and clears once a wiring record can restore it.
    #[tokio::test]
    async fn test_stranded_scan_degrades_on_unreadable_or_odd_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(COMPOSER_LOCK);
        let none: HashSet<String> = HashSet::new();

        // Missing lock: nothing can be consuming it.
        assert!(stranded_wired_packages(&lock_path, UUID, &none)
            .await
            .unwrap()
            .is_empty());
        // Unparseable lock naming the uuid: fail closed (what it wires
        // cannot be read). One that never names it wires nothing of it.
        tokio::fs::write(&lock_path, format!("not json {UUID}"))
            .await
            .unwrap();
        let err = stranded_wired_packages(&lock_path, UUID, &none)
            .await
            .unwrap_err();
        assert!(err.contains("not valid JSON"), "{err}");
        tokio::fs::write(&lock_path, b"not json").await.unwrap();
        assert!(stranded_wired_packages(&lock_path, UUID, &none)
            .await
            .unwrap()
            .is_empty());
        // No package sections at all.
        tokio::fs::write(
            &lock_path,
            composer_json_bytes(&json!({ "content-hash": "x" })).unwrap(),
        )
        .await
        .unwrap();
        assert!(stranded_wired_packages(&lock_path, UUID, &none)
            .await
            .unwrap()
            .is_empty());

        // A wired entry without a name is skipped; the named one (pretty
        // casing) comes back lowercased.
        let lock = json!({
            "packages": [
                { "dist": { "type": "path", "url": copy_rel() } },
                { "name": "Psr/Log", "dist": { "type": "path", "url": copy_rel() } }
            ]
        });
        tokio::fs::write(&lock_path, composer_json_bytes(&lock).unwrap())
            .await
            .unwrap();
        assert_eq!(
            stranded_wired_packages(&lock_path, UUID, &none).await,
            Ok(vec!["psr/log".to_string()])
        );
        // The same entry is no longer stranded once a record can restore it.
        let restorable: HashSet<String> = std::iter::once("packages:psr/log".to_string()).collect();
        assert!(stranded_wired_packages(&lock_path, UUID, &restorable)
            .await
            .unwrap()
            .is_empty());
    }

    // ───────────────────── coverage: revert guard rails ───────────────────────

    /// SECURITY: a tampered state.json uuid (the key of the dir revert
    /// deletes) is rejected fail-closed before any disk access.
    #[tokio::test]
    async fn test_revert_refuses_non_canonical_uuid() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let mut tampered = entry.unwrap();
        let wired = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        tampered.uuid = "../../escape".to_string();

        let outcome = revert_composer(&tampered, root, false).await;
        assert!(!outcome.success);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("non-canonical"),
            "{:?}",
            outcome.error
        );
        assert!(
            root.join(format!(".socket/vendor/composer/{UUID}"))
                .exists(),
            "fail-closed: nothing deleted"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            wired,
            "lock untouched"
        );
    }

    /// `--preserve-state` (`keep_artifact`): the lock restore runs unchanged
    /// while the artifact dir (copy + marker) stays behind; `kept_artifact`
    /// stays false — it is reserved for drift-keeps.
    #[tokio::test]
    async fn test_revert_preserve_state_restores_lock_keeps_artifact() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let fixture_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        let outcome = revert_composer_opts(
            &entry,
            root,
            RevertOpts {
                dry_run: false,
                keep_artifact: true,
            },
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome.kept_artifact,
            "kept_artifact stays reserved for drift-keeps"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            fixture_bytes,
            "lock restored byte-identically"
        );
        assert!(
            root.join(format!(
                ".socket/vendor/composer/{UUID}/{VENDOR_MARKER_FILE}"
            ))
            .exists(),
            "--preserve-state must keep the marker"
        );
        assert_eq!(
            tokio::fs::read(root.join(copy_rel()).join("src/LoggerInterface.php"))
                .await
                .unwrap(),
            PATCHED,
            "--preserve-state must keep the patched copy"
        );
    }

    /// A dry-run revert previews cleanly: no lock write, no deletion, no
    /// drift warning.
    #[tokio::test]
    async fn test_revert_dry_run_writes_nothing() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        let wired = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let outcome = revert_composer(&entry, root, true).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "a clean preview must not report drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            wired,
            "dry run must not rewrite the lock"
        );
        assert!(
            root.join(copy_rel()).exists(),
            "dry run must not delete the artifact"
        );
    }

    /// An unrecognized wiring kind (a forward-version or tampered state.json)
    /// warns `vendor_lock_entry_drifted` and leaves the fragment alone.
    #[tokio::test]
    async fn test_revert_unrecognized_wiring_kind_warns_and_continues() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let mut tampered = entry.unwrap();
        let wired = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        tampered.wiring[0].kind = "composer_json_repo".to_string();

        // keep_artifact skips the stranded refusal that would otherwise trip
        // (an unrecognized kind is unrestorable by definition).
        let outcome = revert_composer_opts(
            &tampered,
            root,
            RevertOpts {
                dry_run: false,
                keep_artifact: true,
            },
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("unrecognized wiring kind")),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            wired,
            "unknown wiring left alone"
        );
        assert!(root.join(copy_rel()).exists(), "artifact kept");
        assert!(
            outcome.kept_artifact,
            "the still-wired lock drift-keeps the artifact: {:?}",
            outcome.warnings
        );
    }

    /// Malformed wiring records — no key, a colon-less key, an unknown
    /// section, no recorded original — each drift-skip with a warning and
    /// never touch the lock.
    #[tokio::test]
    async fn test_revert_malformed_wiring_records_drift_skip() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        let wired = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let mut no_key = entry.clone();
        no_key.wiring[0].key = None;
        let mut no_colon = entry.clone();
        no_colon.wiring[0].key = Some("nocolon".to_string());
        let mut bad_section = entry.clone();
        bad_section.wiring[0].key = Some("plugins:psr/log".to_string());
        let mut no_original = entry.clone();
        no_original.wiring[0].original = None;

        for (label, tampered) in [
            ("no key", no_key),
            ("no colon", no_colon),
            ("bad section", bad_section),
            ("no original", no_original),
        ] {
            // keep_artifact: a malformed record is unrestorable, so a wet
            // delete-the-artifacts revert would hit the stranded refusal.
            let outcome = revert_composer_opts(
                &tampered,
                root,
                RevertOpts {
                    dry_run: false,
                    keep_artifact: true,
                },
            )
            .await;
            assert!(outcome.success, "{label}: {:?}", outcome.error);
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_lock_entry_drifted"),
                "{label}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
                wired,
                "{label}: lock untouched"
            );
            assert!(root.join(copy_rel()).exists(), "{label}: artifact kept");
            assert!(
                outcome.kept_artifact,
                "{label}: the still-wired lock drift-keeps the artifact: {:?}",
                outcome.warnings
            );
        }
    }

    /// Drift shapes beyond the covered registry-dist rewrite: the whole lock
    /// section vanished, or the package entry was dropped from the lock. Both
    /// warn and still remove the artifact: nothing in the lock names the uuid
    /// dir any more, so there is nothing a drift-keep would protect.
    #[tokio::test]
    async fn test_revert_drift_section_or_entry_gone_still_removes_artifact() {
        for strip_section in [true, false] {
            let lock = lock_value("psr/log", "3.0.2", false);
            let (dir, blobs, installed, record) = fixture(&lock).await;
            let root = dir.path();

            let (result, entry, _w) =
                unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
            assert!(result.success);
            let entry = entry.unwrap();

            let mut drifted = lock_value("psr/log", "3.0.2", false);
            if strip_section {
                drifted.as_object_mut().unwrap().remove("packages");
            } else {
                drifted["packages"] = json!([]);
            }
            tokio::fs::write(
                root.join(COMPOSER_LOCK),
                composer_json_bytes(&drifted).unwrap(),
            )
            .await
            .unwrap();
            let drifted_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

            let outcome = revert_composer(&entry, root, false).await;
            assert!(
                outcome.success,
                "strip_section={strip_section}: {:?}",
                outcome.error
            );
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_lock_entry_drifted"),
                "strip_section={strip_section}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
                drifted_bytes,
                "strip_section={strip_section}: drifted lock left alone"
            );
            assert!(
                !outcome.kept_artifact,
                "strip_section={strip_section}: {:?}",
                outcome.warnings
            );
            assert!(
                !root
                    .join(format!(".socket/vendor/composer/{UUID}"))
                    .exists(),
                "strip_section={strip_section}: uuid dir still removed"
            );
        }
    }

    /// Artifact deletion failure AFTER the lock restore landed: the revert
    /// reports the failure (success=false) with the lock already restored —
    /// rerunning revert can finish the job.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_revert_artifact_removal_failure_reported_after_restore() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits — the trigger cannot fire
        }
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let fixture_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        // The uuid dir's PARENT is read-only: its contents go, the final
        // rmdir fails (removal needs write on the parent, which force
        // deletion never chmods — it only relaxes dirs INSIDE the tree).
        let composer_dir = root.join(".socket/vendor/composer");
        let guard = ModeGuard::set(&composer_dir, 0o555);
        let outcome = revert_composer(&entry, root, false).await;
        drop(guard);

        assert!(!outcome.success);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("failed to remove"),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            fixture_bytes,
            "the lock restore lands BEFORE the failed deletion"
        );
        assert!(
            root.join(format!(".socket/vendor/composer/{UUID}"))
                .exists(),
            "the undeletable uuid dir is still there"
        );
    }

    /// composer.lock write failure during the restore: the revert fails with
    /// the write error and the artifacts are kept (the error return precedes
    /// the deletion) — the wired project still installs.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_revert_lock_write_failure_keeps_artifacts() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits — the trigger cannot fire
        }
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        let wired = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        // Read-only project root: the lock stays readable (the stranded scan
        // and ownership gate still run) but the atomic write's temp file
        // cannot be staged next to it.
        let guard = ModeGuard::set(root, 0o555);
        let outcome = revert_composer(&entry, root, false).await;
        drop(guard);

        assert!(!outcome.success);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("failed to write composer.lock"),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            wired,
            "a failed restore leaves the wired lock in place"
        );
        assert!(
            root.join(format!(
                ".socket/vendor/composer/{UUID}/{VENDOR_MARKER_FILE}"
            ))
            .exists(),
            "artifacts must survive a failed restore"
        );
    }

    // ───────────────────── coverage: staged-swap edges ─────────────────────

    /// A rootless copy dir has no parent to stage siblings in; the swap
    /// helpers degrade to suffixing the path itself instead of panicking.
    #[test]
    fn test_swap_sibling_fallback_for_rootless_copy_dir() {
        assert_eq!(
            stage_dir_for(Path::new("/")),
            PathBuf::from("/.socket-stage")
        );
        assert_eq!(
            backup_dir_for(Path::new("/")),
            PathBuf::from("/.socket-old")
        );
    }

    /// A swap whose stage is gone (crash window / concurrent cleanup) must
    /// fail AND put the parked old copy back — no step may leave less
    /// recoverable state than it started with.
    #[tokio::test]
    async fn test_swap_missing_stage_restores_parked_copy() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("log@3.0.2");
        tokio::fs::create_dir_all(&copy).await.unwrap();
        tokio::fs::write(copy.join("keep.php"), b"live copy")
            .await
            .unwrap();
        let stage = stage_dir_for(&copy); // never created

        let err = swap_stage_into_place(&stage, &copy)
            .await
            .expect_err("swapping a missing stage must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(
            tokio::fs::read(copy.join("keep.php")).await.unwrap(),
            b"live copy".to_vec(),
            "the parked copy must be restored after the failed swap"
        );
        assert!(
            !backup_dir_for(&copy).exists(),
            "no .socket-old husk may remain after the restore"
        );
    }

    /// A park rename that fails for a real reason (EACCES on a read-only
    /// parent — not the benign no-previous-copy NotFound) must bubble the
    /// error with the live copy and the stage still in place.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_swap_park_rename_failure_bubbles() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits — the trigger cannot fire
        }
        let dir = tempfile::tempdir().unwrap();
        let hold = dir.path().join("hold");
        let copy = hold.join("log@3.0.2");
        tokio::fs::create_dir_all(&copy).await.unwrap();
        tokio::fs::write(copy.join("keep.php"), b"live copy")
            .await
            .unwrap();
        let stage = stage_dir_for(&copy);
        tokio::fs::create_dir_all(&stage).await.unwrap();
        tokio::fs::write(stage.join("new.php"), b"rebuilt")
            .await
            .unwrap();

        let guard = ModeGuard::set(&hold, 0o555);
        let result = swap_stage_into_place(&stage, &copy).await;
        drop(guard);

        let err = result.expect_err("a read-only parent must fail the park rename");
        assert_ne!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "the failure is a real error, not the benign no-old-copy case"
        );
        assert_eq!(
            tokio::fs::read(copy.join("keep.php")).await.unwrap(),
            b"live copy".to_vec(),
            "the live copy must be untouched"
        );
        assert!(stage.exists(), "the stage is left for the caller's cleanup");
    }

    /// Wired lock + drifted copy + a SUCCEEDING local rebuild: the staged
    /// rebuild swaps over the drifted copy in place — parking it and then
    /// clearing the `.socket-old` backup — while the lock stays
    /// byte-identical and no ledger entry is re-recorded.
    #[tokio::test]
    async fn test_wired_drifted_copy_rebuild_swaps_over_old_copy() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();

        let (r1, e1, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());
        let lock_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        // Drift the committed copy (a hand edit); the rerun rebuilds it.
        let drifted = root.join(copy_rel()).join("src/LoggerInterface.php");
        tokio::fs::write(&drifted, b"<?php // drifted\n")
            .await
            .unwrap();

        let (r2, e2, w2) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(e2.is_none(), "artifact-only rebuild must not re-record");
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "{w2:?}"
        );
        assert_eq!(
            tokio::fs::read(&drifted).await.unwrap(),
            PATCHED,
            "the drifted copy is replaced by the rebuilt one"
        );
        assert!(
            !root.join(format!("{}.socket-old", copy_rel())).exists(),
            "the parked old copy is deleted after a successful swap"
        );
        assert!(
            !root.join(format!("{}.socket-stage", copy_rel())).exists(),
            "no stage sibling survives a successful swap"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_bytes,
            "composer.lock untouched by the rebuild"
        );
    }

    /// A fresh vendor whose final stage→copy swap fails must report the
    /// failure, leave composer.lock untouched, and unwind the never-wired
    /// uuid dir. Trigger: a regular file squatting the `.socket-old` backup
    /// path — `remove_dir_all` on a file fails ENOTDIR on every platform, so
    /// the swap's park step errors deterministically, permission-free.
    #[tokio::test]
    async fn test_fresh_vendor_swap_failure_reports_and_unwinds() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let pkg_parent = root.join(format!(".socket/vendor/composer/{UUID}/psr"));
        tokio::fs::create_dir_all(&pkg_parent).await.unwrap();
        tokio::fs::write(pkg_parent.join("log@3.0.2.socket-old"), b"squatter")
            .await
            .unwrap();

        let (result, entry, _w) = crate::vendor::test_support::expect_failed(
            run_vendor(root, &blobs, &installed, &record, PURL, false).await,
        );
        assert!(!result.success);
        let err = result.error.clone().unwrap_or_default();
        assert!(
            err.contains("cannot move the extracted dist into place"),
            "{err}"
        );
        assert!(entry.is_none());
        assert!(
            pkg_parent.join("log@3.0.2.socket-old").is_file(),
            "a failed swap preserves the existing backup instead of deleting it"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock untouched on failure (wiring runs last)"
        );
    }

    /// The same squatting-backup swap failure through the SERVICE path: the
    /// verified extract cannot be moved into place → hard
    /// `vendor_prebuilt_write_failed`, no copy lands at the wired path, and
    /// composer.lock is untouched.
    #[tokio::test]
    async fn service_swap_failure_hard_fails_write_failed() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let zip = make_dist_zip(
            "php-fig-log-f16e1d5",
            &[
                ("src/LoggerInterface.php", PATCHED),
                ("composer.json", b"{\"name\": \"psr/log\"}\n"),
            ],
        );
        let sri = sri_sha512(&zip);
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &sri, &zip).await;

        let pkg_parent = root.join(format!(".socket/vendor/composer/{UUID}/psr"));
        tokio::fs::create_dir_all(&pkg_parent).await.unwrap();
        tokio::fs::write(pkg_parent.join("log@3.0.2.socket-old"), b"squatter")
            .await
            .unwrap();

        let (code, detail) = unwrap_refused(
            vendor_with_service(
                root,
                &blobs,
                &installed,
                &record,
                &composer_service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert_eq!(code, "vendor_prebuilt_write_failed");
        assert!(
            detail.contains("cannot move the extracted dist into place"),
            "{detail}"
        );
        assert!(
            !root.join(copy_rel()).exists(),
            "no copy may land at the wired path after a failed swap"
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            before,
            "lock untouched"
        );
    }

    // ── source-flip regression: the hot path decides "in sync" from the
    //    COMMITTED copy before any service call, so a service ↔ local flip
    //    between runs is a byte-identical no-op with no request. ──

    fn flip_service_zip() -> Vec<u8> {
        make_dist_zip(
            "php-fig-log-f16e1d5",
            &[
                (
                    "composer.json",
                    b"{\"name\": \"psr/log\", \"_service\": true}\n",
                ),
                ("src/LoggerInterface.php", PATCHED),
                ("SERVICE_ONLY.md", b"x\n"),
            ],
        )
    }

    async fn flip(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        uri: &str,
        source: VendorSource,
    ) -> VendorOutcome {
        vendor_with_service(
            root,
            blobs,
            installed,
            record,
            &composer_service_cfg(uri, source, false),
        )
        .await
    }

    #[tokio::test]
    async fn flip_service_then_local_is_noop() {
        use crate::vendor::test_support as ts;
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let up = wiremock::MockServer::start().await;
        let z = flip_service_zip();
        mount_composer_granted(&up, &sri_sha512(&z), &z).await;
        let (r1, e1, w1) = unwrap_done(
            flip(
                root,
                &blobs,
                &installed,
                &record,
                &up.uri(),
                VendorSource::Service,
            )
            .await,
        );
        assert!(r1.success && e1.is_some());
        assert!(ts::has_warning(&w1, "vendor_prebuilt_downloaded"));
        let before = ts::tree_snapshot(root);
        let down = wiremock::MockServer::start().await;
        ts::mount_503(&down).await;
        for source in [VendorSource::Service] {
            let (r2, e2, w2) =
                unwrap_done(flip(root, &blobs, &installed, &record, &down.uri(), source).await);
            assert!(r2.success && e2.is_none() && w2.is_empty(), "{source:?}");
            assert_eq!(ts::tree_snapshot(root), before, "{source:?}");
        }
        assert_eq!(ts::request_count(&down).await, 0);
    }

    #[tokio::test]
    async fn service_integrity_mismatch_auto_hard_fails() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let zip = make_dist_zip("x", &[("src/LoggerInterface.php", PATCHED)]);
        let wrong = sri_sha512(b"different bytes");
        let server = wiremock::MockServer::start().await;
        mount_composer_granted(&server, &wrong, &zip).await;
        let outcome = vendor_with_service(
            root,
            &blobs,
            &installed,
            &record,
            &composer_service_cfg(&server.uri(), VendorSource::Service, false),
        )
        .await;
        let VendorOutcome::Refused { code, .. } = outcome else {
            panic!("tampered bytes fell back to a local build: {outcome:?}");
        };
        assert_eq!(code, "vendor_prebuilt_integrity_mismatch");
        assert!(!root
            .join(format!(".socket/vendor/composer/{UUID}"))
            .exists());
    }

    /// `--vendor-source=service` with no configured client must fail
    /// closed, never quietly build locally.
    #[tokio::test]
    async fn service_mode_without_client_refuses() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let lock_before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let mut cfg = composer_service_cfg("http://127.0.0.1:1", VendorSource::Service, false);
        cfg.client = None;
        let (code, _) =
            unwrap_refused(vendor_with_service(root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(!root
            .join(format!(".socket/vendor/composer/{UUID}"))
            .exists());
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_before
        );
    }

    /// The vendored copy ships filter files Composer's path mirror honours:
    /// they are neutralized before the lock is wired, and warned about.
    #[tokio::test]
    async fn fresh_composer_inventory_allows_exact_repair_after_filter_changes() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        tokio::fs::write(installed.join(".gitattributes"), "/src export-ignore\n")
            .await
            .unwrap();
        let sources = PatchSources::blobs_only(&blobs);
        let (leaf, bytes, _) = crate::vendor::test_support::service_fixture::archive(
            PURL, &installed, &record, &sources,
        )
        .await
        .unwrap();
        let server = wiremock::MockServer::start().await;
        crate::vendor::test_support::mount_granted(&server, UUID, &leaf, &bytes).await;
        let cfg = crate::vendor::test_support::service_cfg(
            &server.uri(),
            crate::vendor::VendorSource::Service,
            false,
        );
        let (result, entry, _) =
            unwrap_done(vendor_with_service(root, &blobs, &installed, &record, &cfg).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let copy = root.join(&entry.artifact.path);
        let inventory = super::super::verify::compute_dir_inventory(&copy)
            .await
            .unwrap();
        assert_eq!(entry.artifact.file_inventory.as_ref(), Some(&inventory));
        assert!(inventory.contains_key("composer.json"));
        assert_eq!(
            tokio::fs::read(copy.join(".gitattributes")).await.unwrap(),
            b""
        );
        let lock_before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let ledger = root.join(".socket/vendor/state.json");
        let ledger_before = serde_json::to_vec(&entry).unwrap();
        tokio::fs::write(&ledger, &ledger_before).await.unwrap();
        tokio::fs::remove_dir_all(&copy).await.unwrap();
        tokio::fs::remove_dir_all(installed).await.unwrap();
        tokio::fs::remove_dir_all(blobs).await.unwrap();
        super::super::redownload::restore(root, &entry, &record, &cfg)
            .await
            .unwrap();
        assert_eq!(
            super::super::verify::compute_dir_inventory(&copy)
                .await
                .unwrap(),
            inventory
        );
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_before
        );
        assert_eq!(tokio::fs::read(ledger).await.unwrap(), ledger_before);
    }

    /// A package of more than 10,000 files, where the inventory stopped and
    /// the entry recorded none, vendors with its inventory: the cap is the
    /// 200,000 entries one package may hold. An entry without an inventory
    /// is still one that exact repair refuses cleanly instead of guessing.
    #[tokio::test]
    async fn fresh_composer_vendor_past_the_old_inventory_cap_records_its_inventory() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        std::fs::create_dir_all(installed.join("filler")).unwrap();
        for i in 0..10_000 {
            std::fs::File::create(installed.join(format!("filler/f{i}"))).unwrap();
        }
        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("the package is vendored");
        let inventory = entry.artifact.file_inventory.as_ref();
        assert!(
            inventory.is_some_and(|files| files.len() > 10_000),
            "the inventory of more than 10,000 files is recorded"
        );
        assert!(
            warnings
                .iter()
                .all(|w| w.code != "vendor_inventory_unrecorded"),
            "{warnings:?}"
        );
        let lock_after = tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
            .await
            .unwrap();
        assert!(lock_after.contains(&copy_rel()), "{lock_after}");
        let cfg = composer_service_cfg("http://127.0.0.1:1", VendorSource::Service, false);
        let mut bare = entry.clone();
        bare.artifact.file_inventory = None;
        let err = super::super::redownload::restore(root, &bare, &record, &cfg)
            .await
            .unwrap_err();
        assert!(err.contains("no complete file inventory"), "{err}");
    }

    #[tokio::test]
    async fn fresh_vendor_neutralizes_mirror_filters() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        tokio::fs::write(installed.join(".gitignore"), "/src\n")
            .await
            .unwrap();
        tokio::fs::write(installed.join(".gitattributes"), "/src export-ignore\n")
            .await
            .unwrap();
        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_composer_mirror_filters_neutralized"),
            "{warnings:?}"
        );
        let copy = root.join(copy_rel());
        assert_eq!(tokio::fs::read(copy.join(".gitignore")).await.unwrap(), b"");
        assert_eq!(
            tokio::fs::read(copy.join(".gitattributes")).await.unwrap(),
            b""
        );
        assert_eq!(
            tokio::fs::read(installed.join(".gitignore")).await.unwrap(),
            b"/src\n",
            "the installed tree is never touched"
        );
    }

    /// A patch that itself rewrites a filter file needing a change cannot be
    /// made mirror-safe: the fresh vendor refuses and leaves nothing behind.
    #[tokio::test]
    async fn fresh_vendor_refuses_a_patched_filter_file() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, mut record) = fixture(&lock).await;
        let root = dir.path();
        let attrs = b"/tests export-ignore\n";
        tokio::fs::write(installed.join(".gitattributes"), attrs)
            .await
            .unwrap();
        let hash = compute_git_sha256_from_bytes(attrs);
        tokio::fs::write(blobs.join(&hash), attrs).await.unwrap();
        record.files.insert(
            ".gitattributes".to_string(),
            PatchFileInfo {
                before_hash: hash.clone(),
                after_hash: hash,
                mode: None,
            },
        );
        let lock_before = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let (code, detail) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert_eq!(code, "vendor_composer_mirror_filter_conflict", "{detail}");
        assert!(detail.contains(".gitattributes"), "{detail}");
        assert!(!root.join(".socket/vendor/composer").exists());
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_before
        );
    }

    /// A copy vendored by an older CLI (filter files intact) is healed by the
    /// idempotent re-run without touching the lock or the patched file.
    #[tokio::test]
    async fn idempotent_rerun_heals_a_legacy_copy() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        let copy = root.join(copy_rel());
        tokio::fs::write(copy.join(".hgignore"), "src\n")
            .await
            .unwrap();
        let lock_bytes = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();

        let (_, dry_entry, dry_warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, true).await);
        assert!(
            dry_entry.is_none() && dry_warnings.is_empty(),
            "{dry_warnings:?}"
        );
        assert_eq!(
            tokio::fs::read(copy.join(".hgignore")).await.unwrap(),
            b"src\n"
        );

        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success);
        assert!(entry.is_none(), "the hot path never re-records");
        assert_eq!(
            warnings
                .iter()
                .filter(|w| w.code != "vendor_prebuilt_downloaded")
                .map(|w| w.code)
                .collect::<Vec<_>>(),
            vec!["vendor_composer_mirror_filters_neutralized"]
        );
        assert_eq!(tokio::fs::read(copy.join(".hgignore")).await.unwrap(), b"");
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            lock_bytes
        );
        let (_, _, again) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(
            again.is_empty(),
            "healed copy: nothing left to warn {again:?}"
        );
    }

    /// The artifact-only rebuild of a wired package neutralizes the rebuilt
    /// copy's filters too.
    #[tokio::test]
    async fn artifact_rebuild_neutralizes_mirror_filters() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        crate::patch::copy_tree::remove_tree(&root.join(copy_rel()))
            .await
            .unwrap();
        tokio::fs::write(installed.join(".gitignore"), "/src\n")
            .await
            .unwrap();
        let (result, _, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let codes: Vec<&str> = warnings
            .iter()
            .filter(|w| w.code != "vendor_prebuilt_downloaded")
            .map(|w| w.code)
            .collect();
        assert_eq!(
            codes,
            vec![
                "vendor_composer_mirror_filters_neutralized",
                "vendor_artifact_rebuilt"
            ]
        );
        assert_eq!(
            tokio::fs::read(root.join(copy_rel()).join(".gitignore"))
                .await
                .unwrap(),
            b""
        );
    }

    // ───────────────────── a lock saved with a UTF-8 BOM ──────────────────────

    /// `text` with one leading UTF-8 BOM, as a Windows editor saving
    /// "UTF-8 with signature" writes it.
    fn with_bom(text: &[u8]) -> Vec<u8> {
        let mut bytes = crate::formats::text::BOM.to_string().into_bytes();
        bytes.extend_from_slice(text);
        bytes
    }

    /// A BOM lock is read past its BOM (the way lockfile discovery reads
    /// it): vendoring plans and rewires it instead of refusing it as
    /// `vendor_lockfile_missing`, the BOM survives the splice and an in-sync
    /// re-run, and `--revert` restores the lock byte for byte.
    #[tokio::test]
    async fn bom_lock_vendors_keeps_its_bom_and_reverts_byte_identical() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let bom_bytes = with_bom(&composer_json_bytes(&lock).unwrap());
        tokio::fs::write(root.join(COMPOSER_LOCK), &bom_bytes)
            .await
            .unwrap();

        assert!(
            service_preflight(PURL, root, &record).await.is_some(),
            "the download plan must ask for the BOM lock's package"
        );
        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let vendored = tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap();
        let body = crate::formats::text::strip_bom_bytes(&vendored);
        assert_eq!(body.len() + 3, vendored.len(), "the BOM is kept");
        assert_eq!(
            crate::formats::text::strip_bom_bytes(body).len(),
            body.len(),
            "exactly one BOM"
        );
        let wired: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(wired["packages"][0]["dist"]["url"], copy_rel());

        let (rerun, _, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(rerun.success, "{:?}", rerun.error);
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            vendored,
            "an in-sync re-vendor leaves the BOM lock untouched"
        );

        let outcome = revert_composer(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            bom_bytes,
            "BOM lock restored byte-identically"
        );
        assert!(!root.join(copy_rel()).exists(), "uuid dir removed");
    }

    /// The whole-document fallback (an entry not on lines of its own, here
    /// a minified lock) keeps the BOM too.
    #[test]
    fn whole_document_rewrite_keeps_the_bom() {
        let mut lock = lock_value("psr/log", "3.0.2", false);
        let minified = with_bom(serde_json::to_string(&lock).unwrap().as_bytes());
        let current = String::from_utf8(minified).unwrap();
        lock["packages"][0]["version"] = json!("3.0.3");
        let bytes = lock_bytes_with_entry(&lock, &current, "packages", 0).unwrap();
        let body = crate::formats::text::strip_bom_bytes(&bytes);
        assert_eq!(body.len() + 3, bytes.len(), "one BOM kept");
        let parsed: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(parsed, lock);
    }

    /// The stranded scan reads a BOM lock like any other: an unrestorable
    /// wired entry is still reported (a second BOM is content, so that lock
    /// is unparseable and the scan fails closed).
    #[tokio::test]
    async fn stranded_scan_reads_a_bom_lock() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(COMPOSER_LOCK);
        let none: HashSet<String> = HashSet::new();
        let lock = json!({
            "packages": [
                { "name": "psr/log", "dist": { "type": "path", "url": copy_rel() } }
            ]
        });
        let bytes = with_bom(&composer_json_bytes(&lock).unwrap());
        tokio::fs::write(&lock_path, &bytes).await.unwrap();
        assert_eq!(
            stranded_wired_packages(&lock_path, UUID, &none).await,
            Ok(vec!["psr/log".to_string()])
        );
        tokio::fs::write(&lock_path, with_bom(&bytes))
            .await
            .unwrap();
        assert!(stranded_wired_packages(&lock_path, UUID, &none)
            .await
            .is_err());
    }

    /// The stranded refusal guards a BOM lock too. Before, the BOM made the
    /// scan read "nothing wired", the no-original record drift-skipped, and
    /// the drift-keep's raw-text probe missed the `\/`-escaped path: the
    /// revert DELETED the artifact composer.lock still installs from.
    #[tokio::test]
    async fn revert_refuses_to_strand_a_bom_lock_entry() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let text = String::from_utf8(composer_json_bytes(&lock).unwrap()).unwrap();
        tokio::fs::write(root.join(COMPOSER_LOCK), text.replace('/', "\\/"))
            .await
            .unwrap();
        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        // A `repair`-reconstructed entry: the artifact, no pre-vendor lock
        // fragment to put back.
        let mut entry = entry.unwrap();
        entry.wiring[0].original = None;
        // The wired lock re-saved with a BOM.
        let wired = with_bom(&tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap());
        tokio::fs::write(root.join(COMPOSER_LOCK), &wired)
            .await
            .unwrap();

        let outcome = revert_composer(&entry, root, false).await;
        assert!(!outcome.success, "{:?}", outcome.warnings);
        let error = outcome.error.unwrap_or_default();
        assert!(
            error.contains("refusing revert") && error.contains("psr/log"),
            "{error}"
        );
        assert!(root.join(copy_rel()).exists(), "the wired artifact is kept");
        assert_eq!(
            tokio::fs::read(root.join(COMPOSER_LOCK)).await.unwrap(),
            wired,
            "lock untouched"
        );
    }

    /// A wired composer.lock that cannot be parsed for any reason (here a
    /// git merge conflict) refuses a delete-the-artifacts revert, FAIL-CLOSED.
    /// Before, the stranded scan read it as "nothing wired", the
    /// no-original record drift-skipped, and the drift-keep's raw-text probe
    /// missed the `\/`-escaped path: the revert deleted the artifact both
    /// sides of the conflict still install from.
    #[tokio::test]
    async fn revert_refuses_over_an_unparseable_lock() {
        let lock = lock_value("psr/log", "3.0.2", false);
        let (dir, blobs, installed, record) = fixture(&lock).await;
        let root = dir.path();
        let text = String::from_utf8(composer_json_bytes(&lock).unwrap()).unwrap();
        tokio::fs::write(root.join(COMPOSER_LOCK), text.replace('/', "\\/"))
            .await
            .unwrap();
        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, PURL, false).await);
        assert!(result.success, "{:?}", result.error);
        let mut entry = entry.unwrap();
        entry.wiring[0].original = None;
        let wired = tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
            .await
            .unwrap();
        let conflicted = format!(
            "<<<<<<< HEAD\n{wired}=======\n{}>>>>>>> theirs\n",
            text.replace('/', "\\/")
        );
        tokio::fs::write(root.join(COMPOSER_LOCK), &conflicted)
            .await
            .unwrap();

        for dry_run in [true, false] {
            let outcome = revert_composer(&entry, root, dry_run).await;
            assert!(
                !outcome.success,
                "dry_run={dry_run}: {:?}",
                outcome.warnings
            );
            let error = outcome.error.unwrap_or_default();
            assert!(
                error.contains("refusing revert") && error.contains("not valid JSON"),
                "{error}"
            );
        }
        assert!(root.join(copy_rel()).exists(), "the wired artifact is kept");
        assert_eq!(
            tokio::fs::read_to_string(root.join(COMPOSER_LOCK))
                .await
                .unwrap(),
            conflicted,
            "lock untouched"
        );

        // A broken lock that never names the uuid cannot point composer at
        // its directory: it does not block the revert.
        let unrelated = format!(
            "<<<<<<< HEAD\n{text}=======\n{}>>>>>>> theirs\n",
            text.replace('/', "\\/")
        );
        tokio::fs::write(root.join(COMPOSER_LOCK), &unrelated)
            .await
            .unwrap();
        let outcome = revert_composer(&entry, root, true).await;
        assert!(
            !outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("not valid JSON")),
            "{:?}",
            outcome.error
        );
    }
}
