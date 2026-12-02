//! bun vendor backend: LOCK-ONLY `bun.lock` surgery.
//!
//! Spike BN3 proved the lock-only edit is sound on bun 1.3.x: rewriting just the
//! `packages` entry passes `bun install --frozen-lockfile` / `bun ci`, the
//! lock stays byte-stable under plain `bun install`, the entry's integrity
//! (sha512 of the raw tarball bytes) is enforced fail-closed even on plain
//! installs (BN5) — by Bun >= 1.3.10, the release that started verifying
//! the sha512 of URL/local-tarball tuples (registry 4-tuples are verified
//! from >= 1.2.0); every earlier release installs a tampered tarball with
//! exit 0, so on those consumers the integrity we write is a pin they
//! cannot enforce — warm caches never shadow the tarball (BN6), and a
//! fresh checkout installs fully offline (BN7). package.json is left UNTOUCHED —
//! and per-entry edits give exact per-instance targeting that bun's
//! name-only `overrides` cannot (BN4: a name-keyed override collapses EVERY
//! version; a version-scoped override key is a silent no-op).
//!
//! The rewrite (exact arity + spelling pinned by the BN1/BN3 fixtures):
//! every `packages` entry — top-level AND nested `"parent/child"` keys —
//! whose tuple resolves the exact `name@version` moves from the registry
//! 4-tuple `["name@version", "<registry>", {deps}, "sha512-..."]` to the
//! local-tarball 3-tuple `["name@<rel-path>", {deps}, "sha512-<ours>"]`,
//! where `<rel-path>` is the BARE project-relative path
//! (`.socket/vendor/npm/<uuid>/<name>-<version>.tgz` — no `file:`, no `./`;
//! that is the spelling bun itself emits and re-serializes byte-stably) and
//! the integrity is recomputed from the tarball we packed. The `{deps}`
//! object is carried over verbatim (its position shifts from index 2 to 1).
//!
//! `bun.lock` is JSONC (trailing commas), so the surgery is line-oriented —
//! bun emits each packages entry on a single line — under a conservative
//! grammar that fails CLOSED on anything unexpected; the file is never fed
//! to a JSON parser.

use std::path::Path;

use serde_json::Value;

use crate::constants::SOCKET_DIR;
use crate::formats::bun::{BunTextError, BunTextLock};
use crate::manifest::schema::PatchRecord;
use crate::patch::apply::PatchSources;
use crate::utils::fs::{atomic_write_bytes_preserving_mode, read_regular_to_string};
use crate::utils::socket_dir::remove_tree_and_prune;
use crate::vendor::bun_lock_text::{
    decode_json_string, default_trust_detail, default_trust_skip_detail, has_workspace_packages,
    is_bundled_entry, is_user_tarball_entry, live_resolution_keys, lock_version,
    loses_default_trust, packages_bounds, parse_entry_line, patched_dependency_detail,
    patched_dependency_key, patched_dependency_keys, split_name_spec, BunEntry,
};

use super::common::refused;
use super::npm_common::{
    gate_packages, guard_revert_uuid_dir, refusal_code, tgz_rel_leaf, vendor_npm_family, NpmCommit,
    NpmCoords, NpmLockBackend, NpmStagedPack, NpmVendorRequest, WireCx,
};
use super::path::parse_vendor_path;
use super::source::PackageSource;
use super::state::{VendorEntry, WiringAction, WiringRecord};
use super::{RevertOpts, RevertOutcome, VendorOutcome, VendorWarning};

const BUN_LOCK: &str = "bun.lock";

/// Restore Bun's workspace-local copies from a verified canonical artifact.
/// Returned records can be merged into the entry's wiring without changing
/// package-resolution originals. The bool reports changed artifact bytes.
pub async fn repair_binary_workspace_artifacts(
    project_root: &Path,
    entry: &VendorEntry,
    dry_run: bool,
) -> Result<(Vec<WiringRecord>, bool), String> {
    super::bun_workspace::repair(project_root, entry, dry_run).await
}

/// Reclaim mirrors of a superseded entry after all their fingerprints match.
pub async fn cleanup_binary_workspace_artifacts(
    project_root: &Path,
    entry: &VendorEntry,
    dry_run: bool,
) -> Result<(), String> {
    super::bun_workspace::cleanup(project_root, entry, dry_run).await
}

/// The `WiringRecord.kind` this backend owns: key = the `packages` map key,
/// original/new = the verbatim entry LINE.
pub(super) const KIND_LOCK_PACKAGE: &str = "bun_lock_package";

/// Workspace gate: a `workspace:` packages entry in a lock whose
/// `lockfileVersion` is below 2 refuses with `vendor_bun_workspace_unsupported`.
///
/// WHY (measured with real binaries, cold caches): Bun 1.2.x–1.3.x resolve
/// a workspace-scoped local-tarball path relative to the workspace MEMBER
/// that declares it — our root-relative `.socket/vendor/npm/…` tuple then
/// ENOENTs on `bun install` — while 1.4.x resolves it relative to the
/// lockfile. The property belongs to the consuming bun binary, which the
/// vendoring machine cannot see; a committed lockfileVersion-2 lock is the
/// only proof that every consumer runs Bun >= 1.4, because 1.3.x cannot
/// parse v2 at all, whereas a v1 lock is readable by both.
///
/// The gate is a DELIBERATE OVER-APPROXIMATION: a package declared only by
/// the workspace root vendors and installs correctly on every v1 release
/// too, but the lock cannot cheaply prove which workspace declares the
/// entry (hoisted entries collapse root and member declarations into one
/// key), so every pre-v2 workspace lock refuses. Hosted mode accepts these
/// locks (a URL tuple has no path to resolve), which the remedy points at.
///
/// Bun never bumps an existing lock's version in place — 1.4.x `install`,
/// `--save-text-lockfile`, `--force`, `add` and `update` all keep a v1 lock
/// at version 1; only deleting bun.lock and re-locking writes 2 — so the
/// remedy says exactly that instead of the non-converging "upgrade and run
/// `bun install`".
///
/// The hosted alternative in the remedy is VERSION-SPECIFIC: hosted mode
/// accepts a version-1 workspace lock (a URL tuple has no path to resolve)
/// but refuses a version-0 one (`redirect_bun_workspace_unsupported`,
/// `redirect/mod.rs`), so pointing a Bun 1.1.39–1.1.45 user at `--mode
/// hosted` as-is would only earn them a second refusal with a different
/// remedy. A v0 lock must be re-locked with Bun >= 1.2 (which writes
/// version 1) before hosted mode can take it — and that means DELETING the
/// lock first: measured on this lock shape, an in-place `bun install` keeps
/// v0 on 1.2.0 and fails to resolve on 1.3.14/1.4.2.
fn check_workspace_compatibility(
    text: &str,
    entries: &[BunEntry],
) -> Result<(), (&'static str, String)> {
    // `check_lock_version` already refused a lock with no integer head, so
    // `None` is unreachable here; 0 (the oldest text grammar) is the
    // fail-closed reading if it ever were.
    let version = lock_version(text).unwrap_or(0);
    if version >= 2 || !has_workspace_packages(entries) {
        return Ok(());
    }
    let hosted_alternative = if version == 0 {
        "or delete bun.lock, re-lock with Bun >= 1.2 (which writes lockfileVersion 1) and use \
         `--mode hosted`"
    } else {
        "or use `--mode hosted`, which accepts version-1 workspace locks"
    };
    Err((
        "vendor_bun_workspace_unsupported",
        format!(
            "Bun releases before 1.4 resolve a workspace-scoped local tarball path relative to \
             the workspace member, and a lockfileVersion-{version} lock may still be installed \
             by such a release; delete bun.lock and re-run `bun install` with Bun >= 1.4 (which \
             writes lockfileVersion 2) before vendoring — an in-place `bun install` keeps the \
             existing lockfileVersion — {hosted_alternative}"
        ),
    ))
}

/// Refuse incompatible Bun projects before downloading records into the
/// manifest. Other package managers are left to their own backends.
///
/// PROJECT-LEVEL: this cannot see per-purl state, so it refuses a pre-v2
/// workspace lock even when the purl in question is already vendored in
/// it. The CLI exempts a purl from this refusal before acting on it when
/// [`wired_instances_all_ours`] reports
/// that every lock instance of the purl is already one of our tuples — the
/// same criterion [`vendor_bun`] applies per classified instance, so that
/// in-sync re-runs, superseding-uuid re-vendors and `repair` rebuilds of a
/// project vendored before it grew a workspace member all reach the
/// engine instead of dying here.
pub async fn preflight_vendor(project_root: &Path) -> Result<(), (&'static str, String)> {
    if let Some(refusal) = super::npm_flavor::member_stray_lock_refusal(project_root).await {
        return Err(refusal);
    }
    let path = project_root.join(BUN_LOCK);
    let text = match read_regular_to_string(&path).await {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let binary = project_root.join("bun.lockb");
            if crate::utils::fs::is_symlink(&binary).await {
                return Err((
                    "vendor_bun_lockb_invalid",
                    "bun.lockb is a symbolic link; replace it with a regular file before vendoring"
                        .into(),
                ));
            }
            let bytes = match crate::utils::fs::read_regular_to_bytes(&binary).await {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => {
                    return Err((
                        "vendor_bun_lockb_invalid",
                        format!("cannot read bun.lockb: {error}"),
                    ))
                }
            };
            let lock = super::bun_lockb::BunLockb::parse(&bytes).map_err(|detail| {
                (
                    "vendor_bun_lockb_invalid",
                    format!("cannot parse bun.lockb: {detail}"),
                )
            })?;
            lock.validate_mutation().map_err(|detail| {
                (
                    "vendor_bun_lockb_invalid",
                    format!("cannot rewrite bun.lockb: {detail}"),
                )
            })?;
            lock.packages().map_err(|detail| {
                (
                    "vendor_bun_lockb_invalid",
                    format!("cannot parse bun.lockb: {detail}"),
                )
            })?;
            return Ok(());
        }
        Err(error) => return Err(("vendor_lockfile_missing", error.to_string())),
    };
    let lock = BunTextLock::parse_shared(&text)
        .map_err(|e| ("vendor_lockfile_version_unsupported", e.detail()))?;
    check_workspace_compatibility(&text, &lock.entries)
}

/// Whether `bun.lock` already wires EVERY packages entry resolving the npm
/// `purl`'s `name@version` to one of our `.socket/vendor/npm/` tarballs —
/// any uuid, 3-tuple or the digest-less 2-tuple Bun < 1.3.10 re-saves it
/// as (see [`classify`]). `Ok(false)` when no entry resolves the purl at
/// all (a fresh vendor, or a hosted URL tuple the takeover has yet to
/// revert) or when any resolving instance is still the registry tuple.
///
/// This is the per-purl half of the vendored preflight: [`preflight_vendor`]
/// is project-level and refuses every pre-v2 workspace lock, whereas
/// [`vendor_bun`] skips that gate whenever the instances it would rewrite
/// are already ours — rewriting an `Ours` tuple to another uuid adds no new
/// workspace-relative path, so a superseding patch on a project vendored
/// before it grew a workspace member re-vendors in place, and a `repair`
/// rebuild proceeds. The CLI consults this so its pre-download refusal
/// exempts exactly what the engine would let through, ledger or no ledger
/// (otherwise a wiped `state.json` would turn every such update into a
/// false `vendor_bun_workspace_unsupported`).
///
/// `Err` mirrors [`preflight_vendor`]'s codes (unreadable lock, unsupported
/// version, out-of-grammar packages section); a purl that is not an npm
/// `name@version` yields `Ok(false)` — nothing in the lock can be ours.
pub async fn wired_instances_all_ours(
    project_root: &Path,
    purl: &str,
) -> Result<bool, (&'static str, String)> {
    let Some((name, version)) = super::npm_common::parse_npm_purl(purl) else {
        return Ok(false);
    };
    let text = match read_regular_to_string(&project_root.join(BUN_LOCK)).await {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let bytes = crate::utils::fs::read_regular_to_bytes(&project_root.join("bun.lockb"))
                .await
                .map_err(|error| {
                    (
                        if error.kind() == std::io::ErrorKind::NotFound {
                            "vendor_lockfile_missing"
                        } else {
                            "vendor_bun_lockb_invalid"
                        },
                        format!("cannot read bun.lockb: {error}"),
                    )
                })?;
            let packages =
                super::bun_lockb::BunLockb::parse_packages(&bytes).map_err(|detail| {
                    (
                        "vendor_bun_lockb_invalid",
                        format!("cannot parse bun.lockb: {detail}"),
                    )
                })?;
            let leaf = tgz_rel_leaf(&name, &version);
            let mut matched = false;
            // A record only bundled edges reach is never rewired (#469).
            for package in packages
                .into_iter()
                .filter(|package| package.name == name && !package.bundled_only)
            {
                let ours = parse_vendor_path(&package.resolution)
                    .is_some_and(|path| path.eco == "npm" && path.leaf == leaf);
                if ours {
                    matched = true;
                } else if package.version.as_deref() == Some(version.as_str()) {
                    return Ok(false);
                }
            }
            return Ok(matched);
        }
        Err(error) => return Err(("vendor_lockfile_missing", error.to_string())),
    };
    let lock = BunTextLock::parse_shared(&text)
        .map_err(|e| ("vendor_lockfile_version_unsupported", e.detail()))?;
    let target_spec = format!("{name}@{version}");
    let target_leaf = tgz_rel_leaf(&name, &version);
    let mut matched = 0usize;
    for entry in &lock.entries {
        match classify_rewritable(entry, &target_spec, &name, &target_leaf) {
            Some(TupleShape::Ours { .. }) => matched += 1,
            Some(TupleShape::Registry) => return Ok(false),
            None => {}
        }
    }
    Ok(matched > 0)
}

/// Why the Bun lock does not install `entry`'s committed tarball although it
/// names it: a tuple (record, in `bun.lockb`) resolving to the artifact
/// carries a sha512 that is not the artifact's own. Bun 1.3.10 and later
/// check that digest, so a cold install then fails `Integrity check failed`,
/// and Bun 1.4 keys its tarball cache by it, so a cache that already holds a
/// tarball with the pinned digest installs THAT one without opening the
/// path. Either way the lock does not deliver the vendored bytes, so
/// `vendor --check` reports it and `vex` does not attest the patch. `None`
/// when every pin matches, when the lock carries none for the artifact (the
/// digest-less tuple Bun 1.1.39 to 1.3.9 re-save), or when the lock or the
/// artifact cannot be read (their own checks say so).
pub async fn lock_pin_mismatch(entry: &VendorEntry, project_root: &Path) -> Option<String> {
    let artifact = entry.artifact.path.trim_start_matches("./").to_string();
    if !(artifact.ends_with(".tgz") || artifact.ends_with(".tar.gz")) {
        return None;
    }
    // The canonical path, and the same path under a workspace member (the
    // copies a binary workspace lock resolves through).
    let resolves_to_artifact = |target: &str| {
        let target = target.trim_start_matches("./").replace('\\', "/");
        target == artifact || target.ends_with(&format!("/{artifact}"))
    };
    let binary = binary_lock_drives(project_root);
    let pins: Vec<String> = if binary {
        let bytes = crate::utils::fs::read_regular_to_bytes(&project_root.join("bun.lockb"))
            .await
            .ok()?;
        super::bun_lockb::BunLockb::parse_packages(&bytes)
            .ok()?
            .into_iter()
            .filter(|p| !p.bundled_only && resolves_to_artifact(&p.resolution))
            .filter_map(|p| p.integrity)
            .collect()
    } else {
        let text = read_regular_to_string(&project_root.join(BUN_LOCK))
            .await
            .ok()?;
        let lock = BunTextLock::parse_shared(&text).ok()?;
        lock.entries
            .iter()
            .filter(|e| !is_bundled_entry(e) && matches!(e.elems.len(), 2 | 3))
            .filter(|e| {
                e.elems
                    .first()
                    .and_then(|raw| decode_json_string(raw))
                    .and_then(|spec| {
                        crate::vendor::bun_lock_text::split_name_spec(&spec)
                            .map(|(_, target)| resolves_to_artifact(target))
                    })
                    .unwrap_or(false)
            })
            .filter_map(|e| e.elems.get(2).and_then(|raw| decode_json_string(raw)))
            .collect()
    };
    if pins.is_empty() {
        return None;
    }
    let bytes = crate::utils::fs::read_regular_to_bytes(&project_root.join(&artifact))
        .await
        .ok()?;
    // Vendoring pins sha512. A pin under any other algorithm is not one it
    // wrote, and cannot be the digest of these bytes that Bun checks.
    let actual = crate::utils::digest::sha512_sri_of(&bytes);
    let lock = if binary { "bun.lockb" } else { BUN_LOCK };
    pins.iter().any(|pin| *pin != actual).then(|| {
        format!(
            "{lock} pins {artifact} to a digest that is not that file's sha512, so `bun \
             install` does not install the vendored tarball (it fails the integrity check, \
             or installs a cached tarball with the pinned digest); re-run `socket-patch scan \
             --mode vendored` to rewrite the pin"
        )
    })
}

/// Active vendor resolutions in a binary lock. Old string-pool contents are
/// deliberately ignored so repair and garbage collection cannot resurrect
/// a package whose resolution has already been reverted.
pub async fn binary_vendor_paths(project_root: &Path) -> Result<Vec<String>, String> {
    let bytes = crate::utils::fs::read_regular_to_bytes(&project_root.join("bun.lockb"))
        .await
        .map_err(|e| e.to_string())?;
    Ok(super::bun_lockb::BunLockb::parse_packages(&bytes)?
        .into_iter()
        .filter(|p| parse_vendor_path(&p.resolution).is_some_and(|v| v.eco == "npm"))
        .map(|p| p.resolution)
        .collect())
}

/// Vendor one installed npm package into a bun project (see the module doc).
/// Same contract as `npm_lock::vendor_npm`: refuse-early / wire-last,
/// `entry` present iff `result.success` and not a dry run, and an in-sync
/// re-run synthesizes AlreadyPatched with no entry. The flow is
/// [`vendor_npm_family`]'s; [`BunTextBackend`] is the text-lock grammar
/// (a project driven by `bun.lockb` routes to [`super::bun_binary`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn vendor_bun<'a>(
    purl: &str,
    _installed_dir: impl Into<PackageSource<'a>>,
    project_root: &Path,
    record: &PatchRecord,
    _sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    _force: bool,
    service: Option<&super::VendorServiceConfig>,
) -> VendorOutcome {
    let req = NpmVendorRequest {
        purl,
        project_root,
        record,
        vendored_at,
        dry_run,
        service,
    };
    if binary_lock_drives(project_root) {
        return vendor_npm_family(&super::bun_binary::BunBinaryBackend, req).await;
    }
    vendor_npm_family(&BunTextBackend, req).await
}

/// The text-lock (`bun.lock`) half of [`vendor_bun`].
struct BunTextBackend;

/// [`BunTextBackend`]'s pre-flight product: the lock's lines and parsed
/// entries, the target, and the digest witness read before staging.
struct BunTextPlan {
    lines: Vec<String>,
    entries: Vec<BunEntry>,
    target_spec: String,
    target_leaf: String,
    /// The sha512 of the artifact at the target path before staging (see
    /// [`BunTextBackend::preflight`]).
    prior_artifact_integrity: Option<String>,
}

impl NpmLockBackend for BunTextBackend {
    type Plan = BunTextPlan;

    fn flavor(&self) -> Option<&'static str> {
        Some("bun")
    }

    async fn preflight(
        &self,
        project_root: &Path,
        coords: &NpmCoords,
        warnings: &mut Vec<VendorWarning>,
    ) -> Result<BunTextPlan, Box<VendorOutcome>> {
        let (name, version) = (coords.name.as_str(), coords.version.as_str());

        // ── 2. Read + strictly parse the lock (refuse before any write) ──
        let project = read_project(project_root).await?;

        // ── 3. Pre-flight: at least one rewritable instance ──────────────
        let (target_spec, target_leaf) = preflight_package(&project, coords)?;
        for key in bundled_matches(&project.entries, &target_spec, name, &target_leaf) {
            // LOUD: this copy ships inside its PARENT's tarball, which we do
            // not repack — it stays the unpatched bytes after vendor (#469).
            warnings.push(VendorWarning::new(
                "vendor_bundled_instance_skipped",
                format!(
                    "{BUN_LOCK} entry `{key}` is bundled inside its parent's tarball and CANNOT \
                     be rewritten — that copy stays UNPATCHED; vendor or update the bundling \
                     parent to cover it"
                ),
            ));
        }
        warnings.extend(default_trust_warning(
            project.manifest.as_deref(),
            Some(&project.lock_text),
            name,
            version,
        ));
        for key in user_tarball_matches(&project.entries, name, version) {
            // LOUD: bun installs this copy from its own URL / `file:` spec,
            // never the vendored tuple, so it stays the unpatched bytes (#497).
            warnings.push(VendorWarning::new(
                "vendor_non_registry_entry_skipped",
                user_tarball_detail(&format!("{BUN_LOCK} entry `{key}`"), name, version),
            ));
        }
        let BunProject { lines, entries, .. } = project;

        // BN3 spelling: BARE project-relative path, no `file:`/`./` prefix
        // (the shared pipeline's `prepare_tgz_dest` builds the identical
        // string).
        let rel_tgz = format!("{}/{}", coords.uuid_dir_rel, target_leaf);
        // The sha512 of the artifact already sitting at the target path, if
        // any — the one witness a digest-less in-sync tuple (see `classify`)
        // still has of the digest Bun dropped: the lock line was written from
        // these bytes. With a ledger anchor the shared pipeline reuses
        // exactly these bytes (so this equals the staged integrity); without
        // one it keeps today's behavior. Read BEFORE staging, which may
        // overwrite the file; a missing or non-regular path (a `repair`
        // rebuild after deletion, a FIFO) yields `None`, which the in-sync
        // check treats as "not provably the same bytes". Only a digest-less
        // 2-tuple of OURS at this path can consume it, so every other re-run
        // skips the read + hash.
        let has_digestless_own_tuple = entries.iter().any(|e| {
            e.elems.len() == 2
                && matches!(
                    classify_rewritable(e, &target_spec, name, &target_leaf),
                    Some(TupleShape::Ours { path }) if path == rel_tgz
                )
        });
        let prior_artifact_integrity: Option<String> = if has_digestless_own_tuple {
            let abs = project_root.join(&coords.uuid_dir_rel).join(&target_leaf);
            match tokio::fs::metadata(&abs).await {
                Ok(meta) if meta.is_file() => tokio::fs::read(&abs)
                    .await
                    .ok()
                    .map(|bytes| crate::utils::digest::sha512_sri_of(&bytes)),
                _ => None,
            }
        } else {
            None
        };
        Ok(BunTextPlan {
            lines,
            entries,
            target_spec,
            target_leaf,
            prior_artifact_integrity,
        })
    }

    async fn wire(
        &self,
        plan: BunTextPlan,
        cx: &WireCx<'_>,
        staged: &mut NpmStagedPack,
        _warnings: &mut Vec<VendorWarning>,
    ) -> Result<Option<NpmCommit>, String> {
        let BunTextPlan {
            mut lines,
            entries,
            target_spec,
            target_leaf,
            prior_artifact_integrity,
        } = plan;
        let name = cx.coords.name.as_str();
        let project_root = cx.project_root;
        let rel_tgz = staged.rel_tgz.as_str();
        let packed = &staged.packed;

        // ── 5. Rewrite every matching instance (in-memory) ────────────────
        let mut wiring: Vec<WiringRecord> = Vec::new();
        let mut changed = false;
        // In-sync instances whose digest Bun dropped (see `classify`):
        // re-pinned on disk WITHOUT a wiring record — the ledger already
        // holds this instance's pristine original and `revert_one_record`
        // recognises both spellings — so the run stays an AlreadyPatched
        // no-op for the ledger while ≥ 1.3.10 consumers of the committed
        // lock regain verification.
        let mut healed = false;
        for entry in &entries {
            let Some(shape) = classify_rewritable(entry, &target_spec, name, &target_leaf) else {
                continue;
            };
            let original_line = lines[entry.line_idx].clone();
            // Lines come from a bare `split('\n')`, so a CRLF lock's lines
            // carry a trailing `\r` (the grammar trims it away when
            // parsing). Re-emit it verbatim: the surgery must never mix line
            // endings.
            let cr = if original_line.ends_with('\r') {
                "\r"
            } else {
                ""
            };
            let local_tuple_line = |deps: &str| {
                format!(
                    "{indent}{key}: [\"{name}@{rel_tgz}\", {deps}, \"{integrity}\"]{comma}{cr}",
                    indent = entry.indent,
                    key = entry.key_raw,
                    integrity = packed.integrity,
                    comma = if entry.trailing_comma { "," } else { "" },
                )
            };
            let (deps_verbatim, was_ours) = match shape {
                TupleShape::Registry => (entry.elems[2].clone(), false),
                TupleShape::Ours { path } => {
                    if path == rel_tgz {
                        match entry.elems.get(2) {
                            // Idempotency: an instance already carrying this
                            // exact path and integrity needs no edit and no
                            // wiring record.
                            Some(integrity)
                                if *integrity == format!("\"{}\"", packed.integrity) =>
                            {
                                continue;
                            }
                            // Digest-less re-save of THIS wiring (Bun
                            // 1.1.39–1.3.9) over the SAME bytes the lock was
                            // written from (the artifact found at the path
                            // before this run re-staged it equals the staged
                            // one): heal the line in place, record nothing —
                            // the ledger's fingerprint still holds.
                            None if prior_artifact_integrity.as_deref()
                                == Some(packed.integrity.as_str()) =>
                            {
                                lines[entry.line_idx] = local_tuple_line(&entry.elems[1]);
                                healed = true;
                                continue;
                            }
                            // Same path, different digest — or a digest-less
                            // line whose artifact was missing or differed
                            // before staging. A source flip does not reach
                            // here when the ledger verifies the committed
                            // tarball (it is reused, so the digests agree);
                            // only a missing, corrupt or unanchored artifact
                            // (a `repair` rebuild, a lost state.json) is
                            // re-pinned below like any stale tuple of ours,
                            // so the returned entry carries the rebuilt
                            // artifact's fingerprint (`carry_forward_wiring`
                            // refills the pristine original from the entry it
                            // replaces).
                            _ => {}
                        }
                    }
                    (entry.elems[1].clone(), true)
                }
            };
            let new_line = local_tuple_line(&deps_verbatim);
            lines[entry.line_idx] = new_line.clone();
            wiring.push(WiringRecord {
                file: BUN_LOCK.to_string(),
                kind: KIND_LOCK_PACKAGE.to_string(),
                action: WiringAction::Rewritten,
                key: Some(entry.key.clone()),
                // Never record one of our own (stale) edits as the
                // "original" — revert must restore the pre-vendor registry
                // tuple, not a dangling `.socket/vendor/` pointer from an
                // earlier uuid.
                original: if was_ours {
                    None
                } else {
                    Some(Value::String(original_line))
                },
                new: Some(Value::String(new_line)),
            });
            changed = true;
        }

        // A workspace lock Bun 1.4 migrated from a vendored `bun.lockb` keeps
        // the member paths the binary normalization wrote as inter-workspace
        // literals, so Bun re-resolves the workspace and drops the vendored
        // tuples (#803). Restore each manifest's `workspace:` literal (Bun's
        // own spelling) like the digest heal above: in place, with no wiring
        // record, since a revert has no reason to put the path back.
        let literal_heals = super::bun_lock_text::heal_workspace_literals(&mut lines, |dir| {
            let rel = if dir.is_empty() {
                "package.json".to_string()
            } else {
                format!("{dir}/package.json")
            };
            crate::utils::fs::read_regular_to_bytes_sync(&project_root.join(rel))
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
        });
        healed |= !literal_heals.is_empty();

        // In sync (every instance already points at this uuid with the
        // packed integrity, or with the digest Bun dropped, now re-pinned):
        // the heal is the one write of such a run, and a failed write leaves
        // the still-installable digest-less lock — reported as the failure
        // it is, like every other lock write.
        if changed || healed {
            atomic_write_bytes_preserving_mode(
                &project_root.join(BUN_LOCK),
                lines.join("\n").as_bytes(),
            )
            .await
            .map_err(|e| format!("cannot write {BUN_LOCK}: {e}"))?;
        }
        if !changed {
            return Ok(None);
        }
        Ok(Some(NpmCommit {
            wiring,
            ..NpmCommit::default()
        }))
    }

    fn manifest_warning(&self, name: &str, version: &str) -> VendorWarning {
        // The tuple's deps object mirrors the package's own manifest; the
        // spike has no fixture for a manifest-rewriting patch, so it is
        // preserved verbatim rather than recomputed (fail-safe + loud).
        VendorWarning::new(
            "vendor_dep_manifest_stale",
            format!(
                "the patch rewrites {name}@{version}'s package.json; its {BUN_LOCK} tuple's \
                 dependency object was preserved verbatim — if the patch changed dependency \
                 ranges, run `bun install` to re-resolve them"
            ),
        )
    }
}

/// Whether the project's installs are driven by the native binary lock
/// ([`super::lock_inventory::bun_binary_lock_drives`]). [`vendor_bun`]
/// routes those to [`super::bun_binary`], and the vendor loop's download
/// plan follows the same routing.
pub(super) fn binary_lock_drives(project_root: &Path) -> bool {
    super::lock_inventory::bun_binary_lock_drives(project_root)
}

/// The text lock, read and strictly parsed before any write: version-
/// checked, split into its lines, its packages section in bun's emitted
/// single-line grammar. [`vendor_bun`] reads it per package; the vendor
/// loop's download plan reads it once and gates every package against the
/// same parse ([`preflight_packages`]).
pub(super) struct BunProject {
    lock_text: String,
    lines: Vec<String>,
    entries: Vec<BunEntry>,
    /// The project's own `patchedDependencies` keys (#367).
    user_patched: Vec<String>,
    /// The root `package.json` text, `None` when unreadable.
    manifest: Option<String>,
}

/// The root `package.json` text, `None` when unreadable: the manifest
/// lookups ([`patched_dependency_keys`], [`loses_default_trust`]) then fall
/// back on what the lock mirrors.
pub(super) async fn read_manifest(project_root: &Path) -> Option<String> {
    read_regular_to_string(&project_root.join("package.json"))
        .await
        .ok()
}

/// The warning for a package vendored to a local tarball that Bun 1.3.5+ no
/// longer trusts by default (#371); `None` when its trust is unchanged.
pub(super) fn default_trust_warning(
    manifest: Option<&str>,
    lock: Option<&str>,
    name: &str,
    version: &str,
) -> Option<VendorWarning> {
    loses_default_trust(manifest, lock, name).then(|| {
        VendorWarning::new(
            "vendor_bun_default_trust_lost",
            default_trust_detail(name, version, "a vendored local tarball"),
        )
    })
}

/// Refuse to move a registry copy of a default-trusted package onto a local
/// tarball when the project relies on Bun's default trust to run its
/// install scripts (#371): Bun 1.3.5 and later would skip them on every
/// install and exit 0, leaving a native addon without its binding. A
/// working install is not traded for a patch. The caller asks only when
/// the run would write a new local tuple: a package an earlier run already
/// vendored keeps its wiring, with [`default_trust_warning`].
pub(super) fn refuse_default_trusted(
    manifest: Option<&str>,
    lock: Option<&str>,
    name: &str,
    version: &str,
) -> Result<(), Box<VendorOutcome>> {
    if !loses_default_trust(manifest, lock, name) {
        return Ok(());
    }
    Err(Box::new(refused(
        "vendor_bun_default_trust_refused",
        default_trust_skip_detail(name, version, "a vendored local tarball"),
    )))
}

/// Refuse to vendor a package the project patches itself with `bun patch`
/// (#367): Bun applies that patch only to the resolution it is keyed on
/// (the registry `name@version`, or a hosted or older vendored tarball,
/// #1019), so the tuple for `coords` would silently drop it from every
/// install.
pub(super) fn refuse_user_patched(
    user_patched: &[String],
    coords: &NpmCoords,
) -> Result<(), Box<VendorOutcome>> {
    let (name, version) = (coords.name.as_str(), coords.version.as_str());
    let target = format!("{}/{}", coords.uuid_dir_rel, tgz_rel_leaf(name, version));
    match patched_dependency_key(user_patched, name, version, &target) {
        Some(key) => Err(Box::new(refused(
            "vendor_lock_entry_unsupported",
            patched_dependency_detail(key, name, version),
        ))),
        None => Ok(()),
    }
}

/// Read the lock, refusing (before any write) one that is missing,
/// unreadable, of an unsupported version, or out of grammar.
pub(super) async fn read_project(project_root: &Path) -> Result<BunProject, Box<VendorOutcome>> {
    let lock_text = match read_regular_to_string(&project_root.join(BUN_LOCK)).await {
        Ok(text) => text,
        Err(e) => {
            return Err(Box::new(refused(
                "vendor_lockfile_missing",
                format!("cannot read {BUN_LOCK}: {e} — run `bun install` first"),
            )));
        }
    };
    let (lines, entries) = match BunTextLock::parse(&lock_text) {
        Ok(lock) => (lock.lines, lock.entries),
        Err(BunTextError::Version(detail)) => {
            return Err(Box::new(refused(
                "vendor_lockfile_version_unsupported",
                detail,
            )));
        }
        Err(BunTextError::Packages(detail)) => {
            // SECURITY/fail-closed: never line-splice a lock whose packages
            // section does not match the pinned single-line grammar.
            return Err(Box::new(refused(
                "vendor_lockfile_version_unsupported",
                format!("{BUN_LOCK} packages section is not in bun's emitted shape: {detail}"),
            )));
        }
    };
    let manifest = read_manifest(project_root).await;
    let user_patched = patched_dependency_keys(manifest.as_deref(), Some(&lock_text));
    Ok(BunProject {
        lock_text,
        lines,
        entries,
        user_patched,
        manifest,
    })
}

/// The per-package pre-flight against an already-read lock: at least one
/// instance to rewrite, and the workspace gate when the run would write a
/// new local tuple. `Ok` is the `(name@version, tarball leaf)` pair the
/// classification keyed on. Nothing here reads the package's source or
/// asks the service, so the download plan evaluates it ahead of the loop.
pub(super) fn preflight_package(
    project: &BunProject,
    coords: &NpmCoords,
) -> Result<(String, String), Box<VendorOutcome>> {
    refuse_user_patched(&project.user_patched, coords)?;
    let (name, version) = (coords.name.as_str(), coords.version.as_str());
    let target_spec = format!("{name}@{version}");
    let target_leaf = tgz_rel_leaf(name, version);
    let has_match = project
        .entries
        .iter()
        .any(|e| classify_rewritable(e, &target_spec, name, &target_leaf).is_some());
    if !has_match {
        let bundled = bundled_matches(&project.entries, &target_spec, name, &target_leaf);
        if !bundled.is_empty() {
            // The entry IS in the lock, so "run `bun install`" would be
            // wrong twice over: name the real reason (#469).
            return Err(Box::new(refused(
                "vendor_lock_entry_not_rewritable",
                format!(
                    "every {BUN_LOCK} entry for {name}@{version} ({}) is bundled inside a \
                     parent's tarball and cannot be rewritten — those copies stay UNPATCHED \
                     and `bun install` will not help; vendor or update the bundling parent \
                     to cover them",
                    bundled.join(", ")
                ),
            )));
        }
        let user_tarballs = user_tarball_matches(&project.entries, name, version);
        if !user_tarballs.is_empty() {
            // Likewise: the package IS locked, from a URL / `file:` spec
            // bun installs as written (#497).
            return Err(Box::new(refused(
                "vendor_lock_entry_not_rewritable",
                format!(
                    "every {BUN_LOCK} entry for {name}@{version} ({}) installs it from a URL \
                     or local tarball, not the registry, and cannot be rewritten — those \
                     copies stay UNPATCHED and `bun install` will not help; depend on the \
                     registry release to vendor it",
                    user_tarballs.join(", ")
                ),
            )));
        }
        return Err(Box::new(refused(
            "vendor_lock_entry_not_found",
            format!(
                "{BUN_LOCK} has no packages entry resolving {name}@{version} — make sure \
                 the package is installed and locked (`bun install`) before vendoring"
            ),
        )));
    }
    // Bun writes a key once. On two lines (a merge that kept both sides) it
    // is two entries to this line grammar and one to whatever reads the
    // lock as JSON, and a revert, which finds its line by key, could not
    // tell them apart.
    let twice = project
        .entries
        .iter()
        .filter(|e| classify_rewritable(e, &target_spec, name, &target_leaf).is_some())
        .find(|e| project.entries.iter().filter(|o| o.key == e.key).count() > 1);
    if let Some(entry) = twice {
        return Err(Box::new(refused(
            "vendor_lockfile_version_unsupported",
            format!(
                "{BUN_LOCK} lists the packages entry `{}` more than once; remove the duplicate \
                 line (or run `bun install`, which rewrites the lock) before vendoring",
                entry.key
            ),
        )));
    }
    // Workspace gate, evaluated on the CLASSIFIED target instances rather
    // than the raw lock: it refuses only a run that would WRITE a new
    // local-tarball tuple (a `Registry` instance) into a pre-v2 workspace
    // lock. When every matching instance is already one of ours (`Ours`),
    // the lock carries the local tuple regardless of what this run does —
    // an in-sync re-run must synthesize AlreadyPatched and a `repair`
    // rebuild of a missing/corrupt artifact must proceed (both route here),
    // otherwise a project vendored before it grew a workspace member is
    // refused every maintenance verb and `repair` leaves the lock pointing
    // at a tarball it declined to rebuild. Still ahead of staging, so the
    // refusal precedes every write.
    let writes_new_local_tuple = project.entries.iter().any(|e| {
        matches!(
            classify_rewritable(e, &target_spec, name, &target_leaf),
            Some(TupleShape::Registry)
        )
    });
    if writes_new_local_tuple {
        // Bun trusts by name, so one vendored copy has already taken the
        // default trust from every copy: a registry copy beside it (a later
        // re-resolve adds one) is then vendored like the rest, as hosted
        // mode pins a new copy beside an existing pin.
        let already_vendored = project.entries.iter().any(|e| {
            matches!(
                classify_rewritable(e, &target_spec, name, &target_leaf),
                Some(TupleShape::Ours { .. })
            )
        });
        if !already_vendored {
            refuse_default_trusted(
                project.manifest.as_deref(),
                Some(&project.lock_text),
                name,
                version,
            )?;
        }
        if let Err((code, detail)) =
            check_workspace_compatibility(&project.lock_text, &project.entries)
        {
            return Err(Box::new(refused(code, detail)));
        }
    }
    Ok((target_spec, target_leaf))
}

/// Which of `packages` [`vendor_bun`] would refuse before its first
/// service call, from one read of the lock — routed to the binary
/// backend's gates exactly as [`vendor_bun`] routes the vendoring; see
/// [`super::npm_flavor::preflight_packages`].
pub(crate) async fn preflight_packages(
    project_root: &Path,
    packages: &[(&str, &PatchRecord)],
) -> Vec<Result<(), &'static str>> {
    if binary_lock_drives(project_root) {
        return super::bun_binary::preflight_packages(project_root, packages).await;
    }
    gate_packages(
        read_project(project_root)
            .await
            .map_err(|o| refusal_code(&o)),
        packages,
        |project, coords| {
            preflight_package(project, coords)
                .map(drop)
                .map_err(|o| refusal_code(&o))
        },
    )
}

/// Undo one bun-vendored package: restore the recorded entry lines and
/// remove the artifact dir. Reverse application order; per-record ownership
/// is re-checked against the live line (drift ⇒ warning, left alone).
/// Test-only shorthand — production routes through [`revert_bun_opts`]
/// (via [`super::npm_flavor::revert_npm_any_opts`]).
#[cfg(test)]
pub(crate) async fn revert_bun(
    entry: &VendorEntry,
    project_root: &Path,
    dry_run: bool,
) -> RevertOutcome {
    revert_bun_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// [`revert_bun`] with full [`RevertOpts`]: `keep_artifact` skips the
/// artifact deletion — and the refusals that exist only to protect it —
/// while the wiring restore runs unchanged. A revert that restores (or, on
/// a dry run, would restore) the wiring adds [`REINSTALL_REQUIRED`] when
/// the installed tree may keep the vendored copy, so a preview names the
/// same `bun install --force` the real run will.
pub(crate) async fn revert_bun_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    let live_before = live_user_patch_keys(project_root).await;
    let mut outcome = revert_bun_wiring(entry, project_root, opts).await;
    // Only a revert that put a lock entry back can leave Bun keeping a
    // copy: with the lock missing nothing was restored, and with the entry
    // removed (`bun remove`) a plain `bun install` prunes the copy.
    let restored_nothing = outcome.lock_entry_removed()
        || outcome
            .warnings
            .iter()
            .any(|w| w.code == "vendor_lockfile_missing");
    if outcome.success && !outcome.kept_artifact && !restored_nothing {
        let stale = stale_hoisted_copies(project_root, [entry.base_purl.as_str()]).await;
        if !stale.is_empty() {
            outcome.warnings.push(VendorWarning::new(
                REINSTALL_REQUIRED,
                reinstall_advisory(&stale),
            ));
        }
    }
    if outcome.success && !restored_nothing {
        let live_after = live_user_patch_keys(project_root).await;
        for key in live_before.difference(&live_after) {
            outcome.warnings.push(VendorWarning::new(
                PATCHED_DEPENDENCY_DROPPED,
                dropped_patch_detail(key),
            ));
        }
    }
    outcome
}

/// A wet revert took out of the lock the vendored tarball a project's own
/// `bun patch` is keyed by (#1019): Bun stops applying that patch, without
/// failing. The hosted unwind warns the same way as
/// `redirect_bun_patched_dependency_dropped`.
pub const PATCHED_DEPENDENCY_DROPPED: &str = "vendor_bun_patched_dependency_dropped";

/// The detail for a [`live_user_patch_keys`] key an unwind took out of the
/// lock, shared by the hosted and vendored warnings.
pub fn dropped_patch_detail(key: &str) -> String {
    super::bun_lock_text::dropped_patch_detail(key)
}

/// The project's `bun patch` keys that name a hosted or vendored tarball
/// the lock resolves to right now (#1019; see [`live_resolution_keys`]),
/// from the root `package.json` and the text lock's mirror, matched against
/// the text `bun.lock`, or else `bun.lockb`. An unwind compares the set
/// before and after it writes: a key that left it is a patch Bun drops.
/// Empty, with no further read, when the project declares no such key.
pub async fn live_user_patch_keys(project_root: &Path) -> std::collections::BTreeSet<String> {
    let manifest = read_manifest(project_root).await;
    let lock = read_regular_to_string(&project_root.join(BUN_LOCK))
        .await
        .ok();
    let keys = patched_dependency_keys(manifest.as_deref(), lock.as_deref());
    if !keys.iter().any(|k| k.contains('/')) {
        return Default::default();
    }
    if let Some(lock) = lock {
        let Ok(parsed) = BunTextLock::parse(&lock) else {
            return Default::default();
        };
        let specs: Vec<String> = parsed
            .entries
            .iter()
            .filter_map(|e| e.elems.first().and_then(|s| decode_json_string(s)))
            .collect();
        return live_resolution_keys(&keys, specs.iter().map(String::as_str));
    }
    let Ok(bytes) = crate::utils::fs::read_regular_to_bytes(&project_root.join("bun.lockb")).await
    else {
        return Default::default();
    };
    let specs: Vec<String> = super::bun_lockb::BunLockb::parse_packages(&bytes)
        .unwrap_or_default()
        .iter()
        .map(|p| format!("{}@{}", p.name, p.resolution))
        .collect();
    live_resolution_keys(&keys, specs.iter().map(String::as_str))
}

/// A revert (or hosted unwind) left an installed copy Bun may keep: its
/// hoisted linker does not re-extract a package whose lock entry moves
/// from a local or URL tarball back to the registry record of the same
/// `name@version`, so a plain `bun install` (`--frozen-lockfile` too)
/// reports "no changes" and the patched bytes stay installed (#764,
/// measured on 1.1.45, 1.2.23, 1.3.9, 1.3.14 and 1.4.2). The isolated
/// linker relinks to the registry entry, and `bun install --force`
/// reinstalls on both without touching the lock.
pub const REINSTALL_REQUIRED: &str = "vendor_bun_reinstall_required";

/// The `name@version` of each npm purl in `purls` whose installed copy Bun
/// may keep after its lock entry returns to the registry (see
/// [`REINSTALL_REQUIRED`]): `node_modules/<name>` is a real directory (an
/// isolated install links it into `node_modules/.bun/`), or the tree has
/// no `node_modules/.bun/` at all (a hoisted install, where a copy may sit
/// nested under another package). A project with no `node_modules/` has
/// nothing installed to keep.
pub async fn stale_hoisted_copies<'a>(
    project_root: &Path,
    purls: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let modules = project_root.join("node_modules");
    if !tokio::fs::metadata(&modules)
        .await
        .is_ok_and(|m| m.is_dir())
    {
        return Vec::new();
    }
    let hoisted_tree = tokio::fs::symlink_metadata(modules.join(".bun"))
        .await
        .is_err();
    let mut stale = Vec::new();
    for purl in purls {
        let Some((name, version)) = super::npm_common::parse_npm_purl(purl) else {
            continue;
        };
        let copy = tokio::fs::symlink_metadata(modules.join(&name)).await;
        let kept = match copy {
            Ok(m) => m.is_dir(),
            Err(_) => hoisted_tree,
        };
        let label = format!("{name}@{version}");
        if kept && !stale.contains(&label) {
            stale.push(label);
        }
    }
    stale
}

/// The [`REINSTALL_REQUIRED`] detail for the `name@version` labels in
/// `stale` (shared with the hosted unwind's run-level advisory).
pub fn reinstall_advisory(stale: &[String]) -> String {
    format!(
        "Bun's hoisted linker keeps the installed copy of {} when its lock entry returns to \
         the registry: a plain `bun install` reports no changes and node_modules may still \
         hold the patched bytes; run `bun install --force` (or delete node_modules and run \
         `bun install`) to reinstall the upstream copy",
        stale.join(", ")
    )
}

/// The wiring restore behind [`revert_bun_opts`].
async fn revert_bun_wiring(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    if entry
        .wiring
        .iter()
        .any(|r| r.kind == super::bun_binary::KIND || r.kind == "bun_lockb_workspace_artifact")
        || (entry.wiring.is_empty() && binary_lock_drives(project_root))
    {
        return super::bun_binary::revert(entry, project_root, opts).await;
    }
    let RevertOpts {
        dry_run,
        keep_artifact,
    } = opts;
    // SECURITY: `entry.uuid` comes from the committed, tamper-able
    // state.json and names the directory tree we are about to DELETE.
    // Validate through the same fail-closed grammar vendor used.
    let uuid_dir_rel = match guard_revert_uuid_dir(&entry.uuid) {
        Ok(d) => d,
        Err(outcome) => return outcome,
    };
    // Nothing to replay (a `repair`-reconstructed entry): the artifact may
    // only be removed when bun.lock provably no longer resolves through it
    // — otherwise refuse, fail-closed, instead of silently bricking
    // installs. Runs before the dry-run return so a preview never
    // advertises a revert the wet run refuses. Skipped under
    // `keep_artifact`: the refusal exists only to protect the deletion,
    // which a preserve-state revert never performs.
    if !keep_artifact && entry.wiring.is_empty() {
        if let Some(blocked) = super::npm_lock::guard_unwired_textual_revert(
            project_root,
            &entry.uuid,
            &uuid_dir_rel,
            &[BUN_LOCK],
        )
        .await
        {
            return blocked;
        }
    }
    // A dry run replays the lock in memory like the wet run, only without
    // the write and the artifact deletion: its preview then sees the same
    // `vendor_lockfile_missing` / `vendor_lock_entry_removed` the wet run
    // would, and names the same reinstall advice.
    let mut outcome = RevertOutcome::ok();

    // SECURITY: revert writes are restricted to the one file vendor edits — a
    // poisoned state.json must not be able to point the rewrite at an
    // arbitrary project file. Records naming anything else are skipped with a
    // warning (fail-closed).
    let mut touches_lock = false;
    for rec in &entry.wiring {
        if rec.file != BUN_LOCK {
            outcome.warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "ignoring wiring record for non-allowlisted file `{}`",
                    rec.file
                ),
            ));
            continue;
        }
        touches_lock = true;
    }

    let mut lines: Option<Vec<String>> = None;
    if touches_lock {
        // Guarded read (`read_regular_to_string`, like every sibling revert):
        // a FIFO planted as the committed bun.lock fails fast instead of
        // wedging revert / remove / rollback forever in `open(2)`.
        match read_regular_to_string(&project_root.join(BUN_LOCK)).await {
            Ok(text) => lines = Some(text.split('\n').map(str::to_string).collect()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                outcome.warnings.push(VendorWarning::new(
                    "vendor_lockfile_missing",
                    format!("{BUN_LOCK} is missing; lock entries cannot be restored"),
                ));
            }
            Err(e) => return RevertOutcome::failed(format!("cannot read {BUN_LOCK}: {e}")),
        }
    }

    // An empty registry field means "the default registry", which a
    // committed bunfig.toml or .npmrc can rebind (`registry`, a scope
    // table); with either configuring one, an empty field proves nothing
    // about where an upgrade installs from (#1155).
    let default_registry_pinned =
        !super::npm_common::project_may_redirect_registry(project_root).await;
    let mut dirty = false;
    if let Some(lines) = lines.as_mut() {
        for rec in entry.wiring.iter().rev().filter(|r| r.file == BUN_LOCK) {
            revert_one_record(
                lines,
                rec,
                &entry.uuid,
                default_registry_pinned,
                &mut dirty,
                &mut outcome.warnings,
            );
        }
        if dirty && !dry_run {
            if let Err(e) = atomic_write_bytes_preserving_mode(
                &project_root.join(BUN_LOCK),
                lines.join("\n").as_bytes(),
            )
            .await
            {
                return RevertOutcome::failed(format!("cannot write {BUN_LOCK}: {e}"));
            }
        }
    }

    // LOSSINESS GUARD: when any wiring record was left
    // alone ("drifted; left alone"), the uuid dir may hold the only copy of
    // what the lock — or the redirect ledger's recorded originals — still
    // points at. Keep it (and let the CLI keep the ledger entry) instead of
    // deleting evidence out from under a lock we just refused to touch.
    if outcome.drift_skipped() {
        outcome.keep_artifact(&uuid_dir_rel);
        return outcome;
    }
    // The artifact goes only when no entry still installs from it. The
    // records are restored, but a tuple the ledger has no record of (a
    // nested entry Bun wrote for a later dependent, a line a merge brought
    // back) may still resolve into the uuid dir: deleting it would break
    // every install. Checked on a dry run too, so a preview says the same.
    if !keep_artifact {
        let unrecorded = lines
            .as_deref()
            .and_then(|lines| entry_resolving_into(lines, &entry.uuid));
        if let Some(key) = unrecorded {
            outcome.warnings.push(VendorWarning::new(
                super::RESIDUAL_REFERENCE_CODE,
                format!(
                    "{BUN_LOCK} entry `{key}` still installs from {uuid_dir_rel} and the vendor \
                     ledger has no record of wiring it; point it back at the registry release \
                     (`bun install` after restoring the dependency's version) and re-run the \
                     revert"
                ),
            ));
            outcome.keep_artifact_for_reference(&uuid_dir_rel);
            return outcome;
        }
    }
    if dry_run {
        return outcome;
    }

    // `--preserve-state` (`keep_artifact`): the wiring restore above already
    // ran; the artifact dir stays behind (and the caller keeps the ledger
    // entry), so only the deletion is skipped.
    if !keep_artifact {
        if super::npm_flavor::keep_artifact_while_lock_references_it(
            &mut outcome,
            project_root,
            &[BUN_LOCK],
            &entry.uuid,
            &uuid_dir_rel,
        )
        .await
        {
            return outcome;
        }
        // The last npm-family entry leaves `.socket/vendor/npm/` (and
        // `.socket/vendor/`) empty: the shared helper prunes them so a
        // reverted project carries no vendor residue (non-recursive:
        // siblings keep them).
        let uuid_dir = project_root.join(&uuid_dir_rel);
        if let Err(e) = remove_tree_and_prune(&uuid_dir, &project_root.join(SOCKET_DIR)).await {
            return RevertOutcome::failed(format!("cannot remove {uuid_dir_rel}: {e}"));
        }
    }
    outcome
}

pub(super) fn revert_one_record(
    lines: &mut [String],
    rec: &WiringRecord,
    entry_uuid: &str,
    default_registry_pinned: bool,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let drifted = |detail: String| VendorWarning::new("vendor_lock_entry_drifted", detail);
    if rec.kind != KIND_LOCK_PACKAGE {
        warnings.push(drifted(format!(
            "unknown wiring kind `{}`; left alone",
            rec.kind
        )));
        return;
    }
    let Some(key) = rec.key.as_deref() else {
        warnings.push(drifted("wiring record has no key; left alone".to_string()));
        return;
    };
    // Lenient location scan: unparseable foreign lines are ignored — ours
    // must parse (we wrote it) or compare byte-equal to `rec.new`.
    let Some((start, end)) = packages_bounds(lines) else {
        warnings.push(drifted(format!(
            "{BUN_LOCK} has no packages section; `{key}` not restored"
        )));
        return;
    };
    let mut candidates: Vec<(usize, BunEntry)> = lines[start + 1..end]
        .iter()
        .enumerate()
        .filter_map(|(off, line)| {
            let parsed = parse_entry_line(line).ok()?;
            (parsed.key == key).then_some((start + 1 + off, parsed))
        })
        .collect();
    // Bun writes a key once. Where a merge left it on several lines, the
    // record undoes the line it wrote, else one still resolving into the
    // uuid dir, and only then settles for a line that is already restored:
    // two records of one key each undo their own line.
    fn recorded(fragment: &Option<Value>) -> Option<&str> {
        fragment.as_ref().and_then(Value::as_str)
    }
    let is = |wanted: Option<&str>| {
        candidates
            .iter()
            .position(|(idx, _)| Some(lines[*idx].as_str()) == wanted && wanted.is_some())
    };
    let pick = is(recorded(&rec.new))
        .or_else(|| {
            candidates
                .iter()
                .position(|(_, parsed)| resolves_into(parsed, entry_uuid))
        })
        .or_else(|| is(recorded(&rec.original)))
        .unwrap_or(0);
    let located = (!candidates.is_empty()).then(|| candidates.swap_remove(pick));
    if let Some((idx, parsed)) = located {
        // ALREADY CONVERGED: the live line equals the recorded pre-vendor
        // original — an earlier partial revert (or the user, by hand)
        // already restored this record. Not drift: stay silent so the
        // drift-skip keep gate can converge instead of re-flagging the
        // restored line forever.
        if rec.original.as_ref().and_then(Value::as_str) == Some(lines[idx].as_str()) {
            return;
        }
        // Ours iff the line is exactly what we wrote, or its tuple still
        // points into OUR uuid dir (a re-serialized but unmoved entry —
        // including the digest-less 2-tuple Bun 1.1.39–1.3.9 re-save our
        // 3-tuple as on any later lock re-save; the path is the claim, the
        // dropped sha512 proves nothing either way).
        let exact = Some(lines[idx].as_str()) == rec.new.as_ref().and_then(Value::as_str);
        let ours_uuid = resolves_into(&parsed, entry_uuid);
        if !exact && !ours_uuid {
            // MOVED OFF THE VENDORED VERSION, not drifted (#1155): `bun
            // update` / `bun add pkg@other` re-locked the entry at another
            // registry version, so the vendored version left the lock graph
            // exactly as after `bun remove`. Nothing to restore; the caller
            // keeps the artifact only while the lock still resolves through
            // it. A same-version re-resolution stays drift.
            if let Some(live_version) = version_moved_off(rec, &parsed, default_registry_pinned) {
                warnings.push(VendorWarning::new(
                    super::LOCK_ENTRY_REMOVED_CODE,
                    format!(
                        "lock entry `{key}` now locks version {live_version}; the vendored \
                         version is no longer installed, so there is nothing to restore"
                    ),
                ));
                return;
            }
            warnings.push(drifted(format!(
                "lock entry `{key}` was re-resolved since vendoring; left alone"
            )));
            return;
        }
        match rec.original.as_ref().and_then(Value::as_str) {
            Some(original) => {
                lines[idx] = original.to_string();
                *dirty = true;
            }
            None => {
                // The record rewrote one of our own earlier edits, so there
                // is no pre-vendor tuple to restore (by design). Surface it
                // instead of guessing a registry tuple.
                warnings.push(drifted(format!(
                    "lock entry `{key}` has no recorded pre-vendor original; left as-is \
                     (run `bun install` to re-resolve it from the registry)"
                )));
            }
        }
        return;
    }
    // REMOVED, not drifted (#665): `bun remove` dropped the entry. The
    // caller keeps the artifact only while the lock still resolves
    // through it.
    warnings.push(VendorWarning::new(
        super::LOCK_ENTRY_REMOVED_CODE,
        format!("lock entry `{key}` no longer exists; nothing to restore"),
    ));
}

/// Whether `entry`'s tuple is a local tarball under `uuid`'s artifact dir:
/// the 3-tuple vendoring writes, or the digest-less 2-tuple Bun 1.1.39–1.3.9
/// re-save it as.
fn resolves_into(entry: &BunEntry, uuid: &str) -> bool {
    matches!(entry.elems.len(), 2 | 3)
        && decode_json_string(&entry.elems[0])
            .and_then(|spec| split_name_spec(&spec).map(|(_, p)| p.to_string()))
            .and_then(|path| parse_vendor_path(&path))
            .is_some_and(|p| p.eco == "npm" && p.uuid == uuid)
}

/// The key of the first `packages` entry still resolving into `uuid`'s
/// artifact dir.
fn entry_resolving_into(lines: &[String], uuid: &str) -> Option<String> {
    let (start, end) = packages_bounds(lines)?;
    lines[start + 1..end]
        .iter()
        .filter_map(|line| parse_entry_line(line).ok())
        .find(|entry| resolves_into(entry, uuid))
        .map(|entry| entry.key)
}

/// The package name and registry version an entry tuple locks
/// (`"left-pad@1.3.1"` → `("left-pad", "1.3.1")`), or `None` for any other
/// spec (a vendored path, a URL, `file:`/`github:`).
fn registry_name_version(entry: &BunEntry) -> Option<(String, String)> {
    let spec = decode_json_string(entry.elems.first()?)?;
    let (name, version) = split_name_spec(&spec)?;
    let plain = !version.is_empty()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    plain.then(|| (name.to_string(), version.to_string()))
}

/// The live entry's registry version when the user moved the package to
/// another version from the same registry since vendoring: same package
/// name, same registry field (the tuple's second element) as the pre-vendor
/// tuple in `rec.original`, different version. `None` otherwise, which
/// keeps the caller's drift verdict: an `original: None` record, a URL or
/// `file:` spec, another package or another registry is not a plain upgrade
/// and must keep the artifact and leave `vendor --check` red.
fn version_moved_off(
    rec: &WiringRecord,
    live: &BunEntry,
    default_registry_pinned: bool,
) -> Option<String> {
    let (live_name, live_version) = registry_name_version(live)?;
    let original = parse_entry_line(rec.original.as_ref().and_then(Value::as_str)?).ok()?;
    let (original_name, original_version) = registry_name_version(&original)?;
    let live_registry = decode_json_string(live.elems.get(1)?)?;
    let same_registry = Some(&live_registry) == decode_json_string(original.elems.get(1)?).as_ref()
        && (!live_registry.is_empty() || default_registry_pinned);
    (same_registry && live_name == original_name && live_version != original_version)
        .then_some(live_version)
}

// ───────────────────────── vendor-specific classification ─────────────────
// The conservative line grammar (`BunEntry`, `parse_*`, `scan_*`, …) lives in
// `crate::vendor::bun_lock_text`; this module keeps only the vendor tuple
// classification that decides which parsed entries to rewrite.

/// What a matching entry's tuple looks like.
enum TupleShape {
    /// Registry 4-tuple `["name@version", "<registry>", {deps}, "sha512-…"]`.
    Registry,
    /// Our local tuple (any uuid; the caller decides current vs stale): the
    /// 3-tuple we write, or the digest-less 2-tuple Bun 1.1.39–1.3.9 re-save
    /// it as (`elems.len()` tells them apart; only a 3-tuple has `elems[2]`).
    Ours { path: String },
}

/// [`classify`] for the instances vendoring may rewrite: a bundled entry
/// ([`is_bundled_entry`]) is unpacked from its parent's tarball and never
/// read, so it is no rewrite target whatever its spec says (#469).
fn classify_rewritable(
    entry: &BunEntry,
    target_spec: &str,
    name: &str,
    target_leaf: &str,
) -> Option<TupleShape> {
    if is_bundled_entry(entry) {
        return None;
    }
    classify(entry, target_spec, name, target_leaf)
}

/// Keys of the bundled entries that resolve the target `name@version`.
fn bundled_matches(
    entries: &[BunEntry],
    target_spec: &str,
    name: &str,
    target_leaf: &str,
) -> Vec<String> {
    entries
        .iter()
        .filter(|e| classify(e, target_spec, name, target_leaf).is_some() && is_bundled_entry(e))
        .map(|e| e.key.clone())
        .collect()
}

/// Keys of the non-bundled entries that install `name@version` from a user
/// URL / `file:` tarball (#497): bun installs those from their own spec, so
/// no vendored tuple reaches them.
fn user_tarball_matches(entries: &[BunEntry], name: &str, version: &str) -> Vec<String> {
    entries
        .iter()
        .filter(|e| is_user_tarball_entry(e, name, version) && !is_bundled_entry(e))
        .map(|e| e.key.clone())
        .collect()
}

/// The stays-UNPATCHED detail for a user tarball copy at `label`, shared
/// by the text and binary backends.
pub(super) fn user_tarball_detail(label: &str, name: &str, version: &str) -> String {
    format!(
        "{label} installs {name}@{version} from a URL or local tarball, not the registry, \
         and CANNOT be rewritten — bun installs it from that spec, so that copy stays \
         UNPATCHED; depend on the registry release to vendor it"
    )
}

/// Classify an entry against the target: `Some(Registry)` for the exact
/// `name@version` registry tuple, `Some(Ours{..})` for one of our own
/// `.socket/vendor/npm/` tuples for the same `name@version` (any uuid),
/// `None` otherwise. The Ours arm matches on the uuid-independent tarball
/// leaf, NOT the name alone: a vendored tuple for ANOTHER version of the
/// same package is someone else's edit (two patched versions can coexist in
/// one lock — nested instances) and must never be cross-clobbered. It
/// accepts the 2-tuple spelling too: Bun 1.1.39–1.3.9 drop a local tarball
/// tuple's `"sha512-…"` on any lock re-save (`bun add`, `bun install` after
/// a manifest change), leaving spec and meta intact — still our wiring, so
/// re-runs stay in sync, `repair` can rebuild and revert can unwind it
/// instead of refusing `vendor_lock_entry_not_found` / `_drifted`.
fn classify(
    entry: &BunEntry,
    target_spec: &str,
    name: &str,
    target_leaf: &str,
) -> Option<TupleShape> {
    let spec = decode_json_string(entry.elems.first()?)?;
    match entry.elems.len() {
        4 if spec == target_spec
            && decode_json_string(&entry.elems[1]).is_some()
            && entry.elems[2].starts_with('{')
            && decode_json_string(&entry.elems[3]).is_some() =>
        {
            Some(TupleShape::Registry)
        }
        2 | 3 => {
            let (entry_name, path) = split_name_spec(&spec)?;
            if entry_name != name || !entry.elems[1].starts_with('{') {
                return None;
            }
            let parts = parse_vendor_path(path)?;
            (parts.eco == "npm" && parts.leaf == target_leaf).then(|| TupleShape::Ours {
                path: path.to_string(),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::apply::{ApplyResult, VerifyStatus};
    use crate::patch::copy_tree::remove_tree;
    use base64::Engine as _;
    use sha2::{Digest, Sha512};
    use std::collections::HashMap;
    use std::path::PathBuf;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const ORIG_INDEX: &[u8] = b"module.exports = () => 'orig';\n";
    const PATCHED_INDEX: &[u8] = b"module.exports = () => 'patched';\n";

    /// The spike tarball's integrity, as committed in the after-fixtures.
    /// Our pack produces a DIFFERENT (deterministic) tarball, so fixture
    /// comparisons substitute the actual integrity for this token —
    /// everything else must be byte-identical.
    const SPIKE_INTEGRITY: &str =
        "sha512-BeCz4t+xVlVhKgnBa2K5pAR1MKUgHxv3w9G4T/ADxBhxHNY1ByfS0zcyKi6WQYEM+W2MbTE5kpwwVpgkS//6lQ==";

    // ── tool-generated byte-exact oracles ─────────────────────────────────
    // Provenance: spike fixture bn3-lock-only/{before,after}/bun.lock — the
    // decisive lock-only pair, bun 1.3.14 (frozen install passes, plain
    // install + `bun ci` keep the after-lock byte-identical).
    const BN3_BEFORE_LOCK: &str = r#"{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "bn3-lockonly",
      "dependencies": {
        "left-pad": "1.3.0",
      },
    },
  },
  "packages": {
    "left-pad": ["left-pad@1.3.0", "", {}, "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="],
  }
}
"#;
    const BN3_AFTER_LOCK: &str = r#"{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "bn3-lockonly",
      "dependencies": {
        "left-pad": "1.3.0",
      },
    },
  },
  "packages": {
    "left-pad": ["left-pad@.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz", {}, "sha512-BeCz4t+xVlVhKgnBa2K5pAR1MKUgHxv3w9G4T/ADxBhxHNY1ByfS0zcyKi6WQYEM+W2MbTE5kpwwVpgkS//6lQ=="],
  }
}
"#;
    const BN3_PKG: &str = r#"{
  "name": "bn3-lockonly",
  "version": "1.0.0",
  "dependencies": {
    "left-pad": "1.3.0"
  }
}
"#;

    // Provenance: spike fixture bn4c-targeted-nested/{before,after}/bun.lock —
    // per-instance targeting: ONLY the nested "haspad/left-pad" (1.3.0)
    // moves; the root "left-pad" (1.2.0) stays the registry tuple.
    const BN4C_BEFORE_LOCK: &str = r#"{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "bn4c-targeted",
      "dependencies": {
        "haspad": "file:./haspad-1.0.0.tgz",
        "left-pad": "1.2.0",
      },
    },
  },
  "packages": {
    "haspad": ["haspad@./haspad-1.0.0.tgz", { "dependencies": { "left-pad": "^1.3.0" } }, "sha512-Ct3JBgq1p/gbE4bZVj4DH8g6yueYk9gzR70Z0IXrjsI2UxcieFppUx84kdARnyO1wKM1p6dNw0hgTYnokLEtOQ=="],

    "left-pad": ["left-pad@1.2.0", "", {}, "sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg=="],

    "haspad/left-pad": ["left-pad@1.3.0", "", {}, "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="],
  }
}
"#;
    const BN4C_AFTER_LOCK: &str = r#"{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "bn4c-targeted",
      "dependencies": {
        "haspad": "file:./haspad-1.0.0.tgz",
        "left-pad": "1.2.0",
      },
    },
  },
  "packages": {
    "haspad": ["haspad@./haspad-1.0.0.tgz", { "dependencies": { "left-pad": "^1.3.0" } }, "sha512-Ct3JBgq1p/gbE4bZVj4DH8g6yueYk9gzR70Z0IXrjsI2UxcieFppUx84kdARnyO1wKM1p6dNw0hgTYnokLEtOQ=="],

    "left-pad": ["left-pad@1.2.0", "", {}, "sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg=="],

    "haspad/left-pad": ["left-pad@.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz", {}, "sha512-BeCz4t+xVlVhKgnBa2K5pAR1MKUgHxv3w9G4T/ADxBhxHNY1ByfS0zcyKi6WQYEM+W2MbTE5kpwwVpgkS//6lQ=="],
  }
}
"#;

    // Scoped package: the vendored spec embeds an `@` inside the path
    // (`@scope/pkg@.socket/vendor/npm/<uuid>/@scope/pkg-1.0.0.tgz` — the
    // scope stays a real subdirectory in the tarball leaf), so name/path
    // splitting must not key on the LAST `@`.
    const SCOPED_BEFORE_LOCK: &str = r#"{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "scoped-fixture",
      "dependencies": {
        "@scope/pkg": "1.0.0",
      },
    },
  },
  "packages": {
    "@scope/pkg": ["@scope/pkg@1.0.0", "", {}, "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="],
  }
}
"#;

    struct Fixture {
        tmp: tempfile::TempDir,
        record: PatchRecord,
        /// Where the patched instance is installed (nested for bn4c).
        installed: PathBuf,
    }

    impl Fixture {
        fn root(&self) -> &Path {
            self.tmp.path()
        }

        fn rel_tgz(&self) -> String {
            format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz")
        }

        async fn read_lock(&self) -> String {
            tokio::fs::read_to_string(self.root().join(BUN_LOCK))
                .await
                .unwrap()
        }

        /// The actual SRI of the tarball our pack produced.
        async fn actual_integrity(&self) -> String {
            let tgz = tokio::fs::read(self.root().join(self.rel_tgz()))
                .await
                .unwrap();
            format!(
                "sha512-{}",
                base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&tgz))
            )
        }

        async fn vendor(&self, dry_run: bool) -> VendorOutcome {
            let blobs = self.root().join(".socket/blobs");
            let sources = PatchSources::blobs_only(&blobs);
            crate::vendor::test_support::vendor_bun(
                "pkg:npm/left-pad@1.3.0",
                &self.installed,
                self.root(),
                &self.record,
                &sources,
                "2026-06-09T00:00:00Z",
                dry_run,
                false,
                None,
            )
            .await
        }
    }

    // ── source-flip / outage idempotence (vendor::test_support::npm_flip_suite) ──

    impl crate::vendor::test_support::FlipFixture for Fixture {
        fn flip_root(&self) -> &Path {
            self.root()
        }
        fn flip_key(&self) -> String {
            "pkg:npm/left-pad@1.3.0".to_string()
        }
        fn flip_uuid(&self) -> String {
            self.record.uuid.clone()
        }
        fn flip_artifact_rel(&self) -> String {
            self.rel_tgz()
        }
        fn flip_files(&self) -> Vec<String> {
            vec![BUN_LOCK.to_string(), "package.json".to_string()]
        }
    }

    async fn flip_run(
        fx: &Fixture,
        cfg: Option<&crate::vendor::VendorServiceConfig>,
    ) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        crate::vendor::test_support::vendor_bun(
            "pkg:npm/left-pad@1.3.0",
            &fx.installed,
            fx.root(),
            &fx.record,
            &PatchSources::blobs_only(&blobs),
            "2026-06-09T00:00:00Z",
            false,
            false,
            cfg,
        )
        .await
    }

    async fn flip_fixture() -> Fixture {
        fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await
    }

    async fn flip_fixture_nested() -> Fixture {
        fixture_with(
            BN4C_BEFORE_LOCK,
            "node_modules/haspad/node_modules/left-pad",
        )
        .await
    }

    crate::vendor::test_support::npm_flip_suite!(flip_suite, Fixture, flip_fixture, flip_run);
    crate::vendor::test_support::npm_flip_suite!(
        flip_suite_nested,
        Fixture,
        flip_fixture_nested,
        flip_run
    );

    async fn bun_service_vendored() -> (Fixture, wiremock::MockServer, Vec<u8>, String) {
        use crate::vendor::test_support as ts;
        let probe = flip_fixture().await;
        let _ = expect_done(flip_run(&probe, None).await);
        let local = tokio::fs::read(probe.root().join(probe.rel_tgz()))
            .await
            .unwrap();
        let alt = ts::regzip(&local);
        let server = wiremock::MockServer::start().await;
        ts::mount_granted(&server, UUID, "left-pad-1.3.0.tgz", &alt).await;
        let fx = flip_fixture().await;
        let cfg = ts::service_cfg(&server.uri(), crate::vendor::VendorSource::Service, false);
        let (r, e, _) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        let e = e.unwrap();
        ts::persist(fx.root(), "pkg:npm/left-pad@1.3.0", e).await;
        let wired = fx.read_lock().await;
        assert!(wired.contains(&ts::sri(&alt)));
        server.reset().await;
        ts::mount_503(&server).await;
        (fx, server, alt, wired)
    }

    async fn bun_outage_rerun(
        fx: &Fixture,
        server: &wiremock::MockServer,
    ) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        let cfg = crate::vendor::test_support::service_cfg(
            &server.uri(),
            crate::vendor::VendorSource::Service,
            false,
        );
        expect_done(flip_run(fx, Some(&cfg)).await)
    }

    /// Digest-less 2-tuple (a Bun < 1.3.10 re-save) over a SERVICE-built
    /// artifact, re-run during an outage: the reused committed bytes are the
    /// witness, so the digest heals back to the service SRI with no record,
    /// no request and no rebuild.
    #[tokio::test]
    async fn digestless_tuple_over_service_artifact_heals_under_outage() {
        let (fx, server, alt, wired) = bun_service_vendored().await;
        let state = crate::vendor::state::load_state(fx.root()).await.unwrap();
        let entry = state.entries.values().next().unwrap().clone();
        let (_, digestless) = digestless_lock(&wired, &entry);
        tokio::fs::write(fx.root().join(BUN_LOCK), &digestless)
            .await
            .unwrap();
        let (r, e, w) = bun_outage_rerun(&fx, &server).await;
        assert!(r.success, "{:?}", r.error);
        assert!(e.is_none(), "healed in place, nothing recorded");
        assert!(
            w.iter().all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{w:?}"
        );
        assert_eq!(
            fx.read_lock().await,
            wired,
            "digest healed to the service SRI"
        );
        assert_eq!(
            tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap(),
            alt
        );
        assert_eq!(crate::vendor::test_support::request_count(&server).await, 0);
    }

    #[tokio::test]
    async fn bun_regzipped_tarball_with_untouched_ledger_is_not_reused() {
        let (fx, server, alt, _) = bun_service_vendored().await;
        let reencoded = crate::vendor::test_support::regzip_at(&alt, flate2::Compression::best());
        tokio::fs::write(fx.root().join(fx.rel_tgz()), &reencoded)
            .await
            .unwrap();
        let _before = fx.read_lock().await;
        let _before = fx.read_lock().await;
        let before = fx.read_lock().await;
        let (r, e, _) = bun_outage_rerun(&fx, &server).await;
        assert!(!r.success && e.is_none(), "outage must not rebuild locally");
        assert_eq!(fx.read_lock().await, before);
    }

    /// F7: a patched member edited AND the ledger sha forged to match fails
    /// the afterHash check; the tampered bytes are never pinned.
    #[tokio::test]
    async fn bun_forged_ledger_over_edited_patched_member_is_not_reused() {
        use sha2::Sha256;
        let (fx, server, _, _) = bun_service_vendored().await;
        let evil = {
            let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            for (n, data) in [
                (
                    "package/package.json",
                    br#"{"name":"left-pad","version":"1.3.0"}"#.to_vec(),
                ),
                ("package/index.js", b"module.exports = 'evil';\n".to_vec()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, n, data.as_slice()).unwrap();
            }
            b.into_inner().unwrap().finish().unwrap()
        };
        tokio::fs::write(fx.root().join(fx.rel_tgz()), &evil)
            .await
            .unwrap();
        let mut state = crate::vendor::state::load_state(fx.root()).await.unwrap();
        let e = state.entries.get_mut("pkg:npm/left-pad@1.3.0").unwrap();
        e.artifact.sha256 = hex::encode(Sha256::digest(&evil));
        e.artifact.size = Some(evil.len() as u64);
        crate::vendor::state::save_state(fx.root(), &state)
            .await
            .unwrap();
        let _before = fx.read_lock().await;
        let _before = fx.read_lock().await;
        let before = fx.read_lock().await;
        let (r, e, _) = bun_outage_rerun(&fx, &server).await;
        assert!(!r.success && e.is_none(), "outage must not rebuild locally");
        assert_eq!(fx.read_lock().await, before);
    }

    /// F9: a new record uuid acquires under the new uuid dir; the old
    /// uuid's committed artifact is left alone.
    #[tokio::test]
    async fn bun_new_record_uuid_acquires_under_the_new_uuid_dir() {
        const NEXT: &str = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
        let (mut fx, server, alt, _) = bun_service_vendored().await;
        fx.record.uuid = NEXT.to_string();
        server.reset().await;
        crate::vendor::test_support::mount_granted(&server, NEXT, "left-pad-1.3.0.tgz", &alt).await;
        let (r, e, _) = bun_outage_rerun(&fx, &server).await;
        assert!(r.success, "{:?}", r.error);
        assert_eq!(
            e.expect("a new uuid re-wires").artifact.path,
            format!(".socket/vendor/npm/{NEXT}/left-pad-1.3.0.tgz")
        );
        assert_eq!(
            tokio::fs::read(
                fx.root()
                    .join(format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"))
            )
            .await
            .unwrap(),
            alt
        );
    }

    /// F8: no ledger, no anchor — today's re-pin (the documented residual).
    #[tokio::test]
    async fn bun_missing_ledger_keeps_todays_repin() {
        let (fx, server, _alt, _) = bun_service_vendored().await;
        tokio::fs::remove_file(fx.root().join(".socket/vendor/state.json"))
            .await
            .unwrap();
        let before = fx.read_lock().await;
        let (r, e, _) = bun_outage_rerun(&fx, &server).await;
        assert!(!r.success && e.is_none(), "outage must not rebuild locally");
        assert_eq!(fx.read_lock().await, before);
    }

    /// F10: the tuple reset to the registry line (a `bun install` relock)
    /// with tarball + ledger intact is re-pinned to the COMMITTED bytes.
    #[tokio::test]
    async fn bun_relocked_tuple_is_repinned_to_the_committed_bytes_without_network() {
        let (fx, server, alt, wired) = bun_service_vendored().await;
        tokio::fs::write(fx.root().join(BUN_LOCK), BN3_BEFORE_LOCK)
            .await
            .unwrap();
        let (r, e, w) = bun_outage_rerun(&fx, &server).await;
        assert!(r.success, "{:?}", r.error);
        assert!(e.is_some(), "re-wired (Applied)");
        assert!(
            w.iter().all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{w:?}"
        );
        assert_eq!(fx.read_lock().await, wired);
        assert_eq!(
            tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap(),
            alt
        );
        assert_eq!(crate::vendor::test_support::request_count(&server).await, 0);
    }

    /// F11: a FIFO at the artifact path never wedges and is never reused.
    #[cfg(unix)]
    #[tokio::test]
    async fn bun_fifo_artifact_is_not_reused() {
        let (fx, server, _alt, _) = bun_service_vendored().await;
        let tgz = fx.root().join(fx.rel_tgz());
        tokio::fs::remove_file(&tgz).await.unwrap();
        let c = std::ffi::CString::new(tgz.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let before = fx.read_lock().await;
        let (r, e, _) = bun_outage_rerun(&fx, &server).await;
        assert!(!r.success && e.is_none(), "outage must not rebuild locally");
        assert_eq!(fx.read_lock().await, before);
    }

    /// F12: a package.json-rewriting patch reuses the committed bytes and the
    /// lock stays byte-identical across a flip.
    #[tokio::test]
    async fn bun_package_json_patch_reuse_is_byte_stable() {
        use crate::vendor::test_support as ts;
        async fn pkg_fixture() -> Fixture {
            let mut fx = flip_fixture().await;
            let before = tokio::fs::read(fx.installed.join("package.json"))
                .await
                .unwrap();
            let after: &[u8] = br#"{"name":"left-pad","version":"1.3.0","description":"patched"}"#;
            let after_hash = compute_git_sha256_from_bytes(after);
            tokio::fs::write(fx.root().join(".socket/blobs").join(&after_hash), after)
                .await
                .unwrap();
            fx.record.files.insert(
                "package/package.json".to_string(),
                PatchFileInfo {
                    before_hash: compute_git_sha256_from_bytes(&before),
                    after_hash,
                    mode: None,
                },
            );
            fx
        }
        let probe = pkg_fixture().await;
        let _ = expect_done(flip_run(&probe, None).await);
        let alt = ts::regzip(
            &tokio::fs::read(probe.root().join(probe.rel_tgz()))
                .await
                .unwrap(),
        );
        let server = wiremock::MockServer::start().await;
        ts::mount_granted(&server, UUID, "left-pad-1.3.0.tgz", &alt).await;
        let fx = pkg_fixture().await;
        let cfg = ts::service_cfg(&server.uri(), crate::vendor::VendorSource::Service, false);
        let (r, e, _) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        ts::persist(fx.root(), "pkg:npm/left-pad@1.3.0", e.unwrap()).await;
        let lock1 = fx.read_lock().await;
        server.reset().await;
        ts::mount_503(&server).await;
        let (r, e, w) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        assert!(e.is_none());
        // The (pre-existing, every-run) dependency-object advisory only.
        assert!(
            w.iter().all(|w| w.code == "vendor_dep_manifest_stale"),
            "{w:?}"
        );
        assert_eq!(fx.read_lock().await, lock1);
        assert_eq!(ts::request_count(&server).await, 0);
    }

    async fn fixture_with(lock: &str, installed_rel: &str) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        let installed = root.join(installed_rel);
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(
            installed.join("package.json"),
            br#"{"name":"left-pad","version":"1.3.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(installed.join("index.js"), ORIG_INDEX)
            .await
            .unwrap();

        let blobs = root.join(".socket/blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        let after_hash = compute_git_sha256_from_bytes(PATCHED_INDEX);
        tokio::fs::write(blobs.join(&after_hash), PATCHED_INDEX)
            .await
            .unwrap();

        tokio::fs::write(root.join("package.json"), BN3_PKG)
            .await
            .unwrap();
        tokio::fs::write(root.join(BUN_LOCK), lock).await.unwrap();

        let mut files = HashMap::new();
        files.insert(
            "package/index.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(ORIG_INDEX),
                after_hash,
                mode: None,
            },
        );
        let record = PatchRecord {
            uuid: UUID.to_string(),
            exported_at: "2026-06-01T00:00:00Z".to_string(),
            files,
            vulnerabilities: HashMap::new(),
            description: "test patch".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        };
        Fixture {
            tmp,
            record,
            installed,
        }
    }

    fn expect_done(
        outcome: VendorOutcome,
    ) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        match outcome {
            VendorOutcome::Done {
                result,
                entry,
                warnings,
            } => (result, entry, warnings),
            VendorOutcome::Refused { code, detail } => {
                panic!("expected Done, got Refused {code}: {detail}")
            }
        }
    }

    fn expect_refused(outcome: VendorOutcome, want_code: &str) -> String {
        match outcome {
            VendorOutcome::Refused { code, detail } => {
                assert_eq!(code, want_code, "wrong refusal code ({detail})");
                detail
            }
            VendorOutcome::Done { result, .. } => {
                panic!(
                    "expected Refused {want_code}, got Done (success={})",
                    result.success
                )
            }
        }
    }

    #[tokio::test]
    async fn bn3_fixture_oracle_transform_is_byte_identical_and_pkg_json_untouched() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("success carries a ledger entry");

        let actual = fx.actual_integrity().await;
        assert_ne!(
            actual, SPIKE_INTEGRITY,
            "different tarballs, different hashes"
        );
        assert_eq!(
            fx.read_lock().await,
            BN3_AFTER_LOCK.replace(SPIKE_INTEGRITY, &actual),
            "the BN3 transform, byte-for-byte (3-tuple arity, bare rel path, no file:/./)"
        );
        // LOCK-ONLY: package.json byte-untouched.
        assert_eq!(
            tokio::fs::read_to_string(fx.root().join("package.json"))
                .await
                .unwrap(),
            BN3_PKG
        );

        // Ledger facts.
        assert_eq!(entry.flavor.as_deref(), Some("bun"));
        assert!(entry.pnpm.is_none());
        assert_eq!(entry.artifact.path, fx.rel_tgz());
        assert_eq!(entry.wiring.len(), 1);
        let rec = &entry.wiring[0];
        assert_eq!(rec.file, BUN_LOCK);
        assert_eq!(rec.kind, KIND_LOCK_PACKAGE);
        assert_eq!(rec.action, WiringAction::Rewritten);
        assert_eq!(rec.key.as_deref(), Some("left-pad"));
        assert_eq!(
            rec.original.as_ref().and_then(Value::as_str).unwrap(),
            "    \"left-pad\": [\"left-pad@1.3.0\", \"\", {}, \"sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==\"],",
            "original = the verbatim pre-vendor entry line"
        );
    }

    #[tokio::test]
    async fn bn4c_nested_key_is_rewritten_and_the_other_version_stays_registry() {
        let fx = fixture_with(
            BN4C_BEFORE_LOCK,
            "node_modules/haspad/node_modules/left-pad",
        )
        .await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let actual = fx.actual_integrity().await;
        assert_eq!(
            fx.read_lock().await,
            BN4C_AFTER_LOCK.replace(SPIKE_INTEGRITY, &actual),
            "only the nested haspad/left-pad instance moves (scoping)"
        );
        assert_eq!(entry.wiring.len(), 1);
        assert_eq!(entry.wiring[0].key.as_deref(), Some("haspad/left-pad"));
    }

    #[tokio::test]
    async fn integrity_is_recomputed_from_the_packed_tarball() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let tgz = tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap();
        let expected = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&tgz))
        );
        let live = fx.read_lock().await;
        assert!(
            live.contains(&format!("\"{expected}\"")),
            "lock must carry the recomputed tarball hash, never an inherited one: {live}"
        );
        assert!(!live.contains("sha512-XI5MPzVN"), "registry integrity gone");
        assert_eq!(
            entry.artifact.sha256,
            hex::encode(sha2::Sha256::digest(&tgz))
        );
        assert_eq!(entry.artifact.size, Some(tgz.len() as u64));
    }

    #[tokio::test]
    async fn deps_object_is_preserved_verbatim_with_a_note_when_manifest_rewritten() {
        // The target's registry tuple carries a deps object; it must move
        // from index 2 (4-tuple) to index 1 (3-tuple) VERBATIM.
        let lock = BN3_BEFORE_LOCK.replace(
            r#""left-pad": ["left-pad@1.3.0", "", {}, "#,
            r#""left-pad": ["left-pad@1.3.0", "", { "dependencies": { "wow": "^1.0.0" } }, "#,
        );
        let mut fx = fixture_with(&lock, "node_modules/left-pad").await;

        // The patch ALSO rewrites the package's own package.json.
        let before = br#"{"name":"left-pad","version":"1.3.0"}"#;
        let after: &[u8] =
            br#"{"name":"left-pad","version":"1.3.0","dependencies":{"wow":"^2.0.0"}}"#;
        let after_hash = compute_git_sha256_from_bytes(after);
        tokio::fs::write(fx.root().join(".socket/blobs").join(&after_hash), after)
            .await
            .unwrap();
        fx.record.files.insert(
            "package/package.json".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(before),
                after_hash,
                mode: None,
            },
        );

        let (result, _, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let live = fx.read_lock().await;
        assert!(
            live.contains(&format!(
                "\"left-pad\": [\"left-pad@{}\", {{ \"dependencies\": {{ \"wow\": \"^1.0.0\" }} }}, \"sha512-",
                fx.rel_tgz()
            )),
            "deps object carried verbatim into the 3-tuple: {live}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_dep_manifest_stale" && w.detail.contains("bun install")),
            "loud note that the deps mirror was NOT recomputed: {warnings:?}"
        );
    }

    const UUID_B: &str = "aaaaaaaa-1111-4111-8111-111111111111";

    /// Two patched versions of ONE package must vendor independently: the
    /// second pass must never classify the first pass's vendored tuple (same
    /// name, OTHER version) as its own stale edit and cross-clobber it.
    #[tokio::test]
    async fn two_vendored_versions_of_one_package_do_not_cross_clobber() {
        // Nested haspad/left-pad@1.3.0 (fx.record, UUID) + root left-pad@1.2.0
        // (record_b, UUID_B), each installed where its lock entry says.
        let fx = fixture_with(
            BN4C_BEFORE_LOCK,
            "node_modules/haspad/node_modules/left-pad",
        )
        .await;
        let root_installed = fx.root().join("node_modules/left-pad");
        tokio::fs::create_dir_all(&root_installed).await.unwrap();
        tokio::fs::write(
            root_installed.join("package.json"),
            br#"{"name":"left-pad","version":"1.2.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(root_installed.join("index.js"), ORIG_INDEX)
            .await
            .unwrap();
        let mut record_b = fx.record.clone();
        record_b.uuid = UUID_B.to_string();

        let (result_a, entry_a, _) = expect_done(fx.vendor(false).await);
        assert!(result_a.success, "{:?}", result_a.error);
        let entry_a = entry_a.unwrap();

        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let (result_b, entry_b, _) = expect_done(
            crate::vendor::test_support::vendor_bun(
                "pkg:npm/left-pad@1.2.0",
                &root_installed,
                fx.root(),
                &record_b,
                &sources,
                "2026-06-09T00:00:00Z",
                false,
                false,
                None,
            )
            .await,
        );
        assert!(result_b.success, "{:?}", result_b.error);
        let entry_b = entry_b.unwrap();

        // Each instance points at ITS version's tarball under ITS uuid.
        let live = fx.read_lock().await;
        assert!(
            live.contains(&format!(
                "\"haspad/left-pad\": [\"left-pad@.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz\""
            )),
            "the 1.3.0 instance must survive the 1.2.0 pass untouched: {live}"
        );
        assert!(
            live.contains(&format!(
                "\"left-pad\": [\"left-pad@.socket/vendor/npm/{UUID_B}/left-pad-1.2.0.tgz\""
            )),
            "the 1.2.0 instance lands under its own uuid: {live}"
        );
        // The second pass edits exactly ONE entry and keeps its true
        // pre-vendor registry original (revert data).
        assert_eq!(entry_b.wiring.len(), 1, "{:?}", entry_b.wiring);
        assert_eq!(entry_b.wiring[0].key.as_deref(), Some("left-pad"));
        assert!(
            entry_b.wiring[0]
                .original
                .as_ref()
                .and_then(Value::as_str)
                .is_some_and(|o| o.contains("\"left-pad@1.2.0\"")),
            "original = the registry 1.2.0 tuple: {:?}",
            entry_b.wiring[0].original
        );

        // Full revert round-trips the lock byte-exactly, no drift warnings.
        for entry in [&entry_b, &entry_a] {
            let outcome = revert_bun(entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(lock_warnings(&outcome).is_empty(), "{:?}", outcome.warnings);
        }
        assert_eq!(fx.read_lock().await, BN4C_BEFORE_LOCK, "lock byte-restored");
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID_B}"))
            .exists());
    }

    /// Pre-flight: a lock whose only same-name entries are vendored tuples
    /// for ANOTHER version has nothing rewritable — refuse, never rewrite.
    #[tokio::test]
    async fn preflight_refuses_when_only_other_version_vendored_tuples_exist() {
        // BN3_AFTER_LOCK's only left-pad entry is a vendored 1.3.0 3-tuple;
        // target 1.2.0.
        let fx = fixture_with(BN3_AFTER_LOCK, "node_modules/left-pad").await;
        tokio::fs::write(
            fx.installed.join("package.json"),
            br#"{"name":"left-pad","version":"1.2.0"}"#,
        )
        .await
        .unwrap();
        let mut record = fx.record.clone();
        record.uuid = UUID_B.to_string();
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_bun(
            "pkg:npm/left-pad@1.2.0",
            &fx.installed,
            fx.root(),
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        expect_refused(outcome, "vendor_lock_entry_not_found");
        assert_eq!(
            fx.read_lock().await,
            BN3_AFTER_LOCK,
            "the other version's vendored tuple is never touched"
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID_B}"))
            .exists());
    }

    /// A CRLF lock must stay CRLF: the rewritten entry line re-emits its
    /// trailing `\r`, and revert byte-restores the CRLF original.
    #[tokio::test]
    async fn crlf_lock_keeps_crlf_on_rewritten_lines_and_reverts_byte_exact() {
        let crlf_before = BN3_BEFORE_LOCK.replace('\n', "\r\n");
        let fx = fixture_with(&crlf_before, "node_modules/left-pad").await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let actual = fx.actual_integrity().await;
        assert_eq!(
            fx.read_lock().await,
            BN3_AFTER_LOCK
                .replace(SPIKE_INTEGRITY, &actual)
                .replace('\n', "\r\n"),
            "every line — including the rewritten one — still ends \\r\\n"
        );

        // In-sync re-run stays byte-stable.
        let lock_first = fx.read_lock().await;
        let (result, rerun_entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(rerun_entry.is_none(), "in-sync re-run records nothing");
        assert_eq!(fx.read_lock().await, lock_first);

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(lock_warnings(&outcome).is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read_lock().await,
            crlf_before,
            "CRLF original byte-restored"
        );
    }

    #[tokio::test]
    async fn no_matching_entry_is_refused() {
        // The lock only knows left-pad@1.2.0; the exact 1.3.0 tuple is
        // absent (only the exact version is ever rewritten).
        let lock = BN3_BEFORE_LOCK.replace("left-pad@1.3.0", "left-pad@1.2.0");
        let fx = fixture_with(&lock, "node_modules/left-pad").await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(
            detail.contains("bun install"),
            "actionable detail: {detail}"
        );
        assert_eq!(fx.read_lock().await, lock, "refusal writes nothing");
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// REGRESSION (#469): a `{ "bundled": true }` entry is unpacked from
    /// its PARENT's tarball, so Bun never reads its spec. Vendoring must
    /// not rewrite it: alone it refuses with the real reason (not the
    /// generic "run `bun install`" advice, which cannot help), and beside a
    /// regular entry only the regular one is wired, with a loud warning
    /// that the bundled copy stays unpatched.
    #[tokio::test]
    async fn bundled_entry_is_never_rewired() {
        let bundled_line = r#"    "haspad/left-pad": ["left-pad@1.3.0", "", { "bundled": true }, "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="],"#;

        // Bundled copy only.
        let regular_line = BN3_BEFORE_LOCK
            .lines()
            .find(|l| l.contains("\"left-pad\": ["))
            .unwrap();
        let lock = BN3_BEFORE_LOCK.replace(regular_line, bundled_line);
        let fx = fixture_with(&lock, "node_modules/haspad/node_modules/left-pad").await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_rewritable");
        assert!(
            detail.contains("haspad/left-pad") && detail.contains("UNPATCHED"),
            "{detail}"
        );
        assert_eq!(fx.read_lock().await, lock, "refusal writes nothing");
        assert!(!fx.root().join(".socket/vendor").exists());

        // Bundled copy beside a regular entry of the same version.
        let lock =
            BN3_BEFORE_LOCK.replace(regular_line, &format!("{regular_line}\n\n{bundled_line}"));
        let fx = fixture_with(&lock, "node_modules/left-pad").await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert_eq!(entry.wiring.len(), 1);
        assert_eq!(entry.wiring[0].key.as_deref(), Some("left-pad"));
        assert!(
            fx.read_lock().await.contains(bundled_line),
            "the bundled line keeps its registry bytes"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_bundled_instance_skipped"
                    && w.detail.contains("haspad/left-pad")),
            "{warnings:?}"
        );
    }

    /// REGRESSION (#497): bun installs a remote-URL or `file:` tarball
    /// dependency from its own spec, so vendoring the registry copy beside
    /// it leaves the copy the app loads unpatched. The tarball tuple is
    /// never rewired and is reported loudly (npm's #326); with no registry
    /// copy the vendor refuses with the real reason and writes nothing.
    #[tokio::test]
    async fn user_tarball_copy_is_never_rewired_silently() {
        let regular_line = BN3_BEFORE_LOCK
            .lines()
            .find(|l| l.contains("\"left-pad\": ["))
            .unwrap();
        let nested_line = regular_line.replace("\"left-pad\": [", "\"dep/left-pad\": [");
        for user_line in [
            r#"    "left-pad": ["left-pad@https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", {}, "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="],"#,
            r#"    "left-pad": ["left-pad@./left-pad-1.3.0.tgz", {}, "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="],"#,
        ] {
            // The tarball copy only.
            let lock = BN3_BEFORE_LOCK.replace(regular_line, user_line);
            let fx = fixture_with(&lock, "node_modules/left-pad").await;
            let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_rewritable");
            assert!(
                detail.contains("left-pad") && detail.contains("UNPATCHED"),
                "{detail}"
            );
            assert_eq!(fx.read_lock().await, lock, "refusal writes nothing");
            assert!(!fx.root().join(".socket/vendor").exists());

            // Beside a nested registry copy of the same version.
            let lock =
                BN3_BEFORE_LOCK.replace(regular_line, &format!("{user_line}\n\n{nested_line}"));
            let fx = fixture_with(&lock, "node_modules/dep/node_modules/left-pad").await;
            let (result, entry, warnings) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            assert_eq!(entry.wiring.len(), 1);
            assert_eq!(entry.wiring[0].key.as_deref(), Some("dep/left-pad"));
            assert!(
                fx.read_lock().await.contains(user_line),
                "the tarball line keeps its bytes"
            );
            let skipped = warnings
                .iter()
                .find(|w| w.code == "vendor_non_registry_entry_skipped")
                .unwrap_or_else(|| panic!("{user_line}: {warnings:?}"));
            assert!(
                skipped.detail.contains("`left-pad`") && skipped.detail.contains("UNPATCHED"),
                "{}",
                skipped.detail
            );
        }
    }

    /// REGRESSION (#469), `bun.lockb`: a record only a bundled edge
    /// reaches refuses with the real reason; a record Bun shares between a
    /// regular and a bundled install is vendored for the regular install,
    /// with a loud warning that the bundled copy stays unpatched.
    #[tokio::test]
    async fn binary_bundled_records_are_never_silently_rewired() {
        async fn binary_fixture(shape: &str, installed_rel: &str) -> Fixture {
            let fx = fixture_with("", installed_rel).await;
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/bun-lockb-bundled")
                .join(shape);
            tokio::fs::remove_file(fx.root().join(BUN_LOCK))
                .await
                .unwrap();
            for file in ["bun.lockb", "package.json"] {
                tokio::fs::copy(dir.join(file), fx.root().join(file))
                    .await
                    .unwrap();
            }
            tokio::fs::write(
                fx.installed.join("package.json"),
                br#"{"name":"is-number","version":"7.0.0"}"#,
            )
            .await
            .unwrap();
            fx
        }
        async fn vendor(fx: &Fixture) -> VendorOutcome {
            let blobs = fx.root().join(".socket/blobs");
            crate::vendor::test_support::vendor_bun(
                "pkg:npm/is-number@7.0.0",
                &fx.installed,
                fx.root(),
                &fx.record,
                &PatchSources::blobs_only(&blobs),
                "2026-06-09T00:00:00Z",
                false,
                false,
                None,
            )
            .await
        }

        let fx = binary_fixture("only", "node_modules/@bh/bund/node_modules/is-number").await;
        let before = tokio::fs::read(fx.root().join("bun.lockb")).await.unwrap();
        let detail = expect_refused(vendor(&fx).await, "vendor_lock_entry_not_rewritable");
        assert!(detail.contains("UNPATCHED"), "{detail}");
        assert_eq!(
            tokio::fs::read(fx.root().join("bun.lockb")).await.unwrap(),
            before,
            "refusal writes nothing"
        );

        let fx = binary_fixture("both", "node_modules/is-number").await;
        let (result, entry, warnings) = expect_done(vendor(&fx).await);
        assert!(result.success, "{:?}", result.error);
        assert_eq!(entry.unwrap().wiring.len(), 1);
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_bundled_instance_skipped"),
            "{warnings:?}"
        );
    }

    /// REGRESSION (#497), `bun.lockb`: Bun 1.1.45's record of a root URL /
    /// `file:` tarball dependency is installed from its own resolution, so
    /// vendoring is-odd's nested registry copy reports the tarball copy as
    /// staying unpatched instead of succeeding silently, and that record is
    /// left alone.
    #[tokio::test]
    async fn binary_user_tarball_record_is_reported_unpatched() {
        for shape in ["url", "file"] {
            let fx = fixture_with("", "node_modules/is-odd/node_modules/is-number").await;
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/bun-lockb-user-tarball")
                .join(shape);
            tokio::fs::remove_file(fx.root().join(BUN_LOCK))
                .await
                .unwrap();
            for file in ["bun.lockb", "package.json"] {
                tokio::fs::copy(dir.join(file), fx.root().join(file))
                    .await
                    .unwrap();
            }
            tokio::fs::write(
                fx.installed.join("package.json"),
                br#"{"name":"is-number","version":"6.0.0"}"#,
            )
            .await
            .unwrap();
            let blobs = fx.root().join(".socket/blobs");
            let outcome = crate::vendor::test_support::vendor_bun(
                "pkg:npm/is-number@6.0.0",
                &fx.installed,
                fx.root(),
                &fx.record,
                &PatchSources::blobs_only(&blobs),
                "2026-06-09T00:00:00Z",
                false,
                false,
                None,
            )
            .await;
            let (result, entry, warnings) = expect_done(outcome);
            assert!(result.success, "{shape}: {:?}", result.error);
            assert_eq!(entry.unwrap().wiring.len(), 1, "{shape}: the registry copy");
            let skipped = warnings
                .iter()
                .find(|w| w.code == "vendor_non_registry_entry_skipped")
                .unwrap_or_else(|| panic!("{shape}: {warnings:?}"));
            assert!(skipped.detail.contains("UNPATCHED"), "{}", skipped.detail);
            let lock = tokio::fs::read(fx.root().join("bun.lockb")).await.unwrap();
            let packages = crate::vendor::bun_lockb::BunLockb::parse_packages(&lock).unwrap();
            assert!(
                packages.iter().any(|p| p.name == "is-number"
                    && p.version.is_none()
                    && parse_vendor_path(&p.resolution).is_none()
                    && p.resolution.ends_with("is-number-6.0.0.tgz")),
                "{shape}: the tarball record keeps its resolution: {packages:?}"
            );
        }
    }

    /// REGRESSION (#367): a package the project patches itself with
    /// `bun patch` (package.json `patchedDependencies`, mirrored in
    /// bun.lock) is keyed on its registry `name@version`; a local tarball
    /// tuple would make Bun drop that patch from every install with exit
    /// 0. Vendoring refuses before any write and names the key, from
    /// either source, and the download plan's pre-flight agrees.
    #[tokio::test]
    async fn user_bun_patch_refuses_before_any_write() {
        let key = "left-pad@1.3.0";
        let with_manifest_key = |manifest: &str| {
            let mut value: Value = serde_json::from_str(manifest).unwrap();
            value["patchedDependencies"] =
                serde_json::json!({ key: "patches/left-pad@1.3.0.patch" });
            serde_json::to_string_pretty(&value).unwrap()
        };
        let mirrored_lock = BN3_BEFORE_LOCK.replacen(
            "  \"packages\": {",
            "  \"patchedDependencies\": {\n    \"left-pad@1.3.0\": \"patches/left-pad@1.3.0.patch\",\n  },\n  \"packages\": {",
            1,
        );
        assert_ne!(
            mirrored_lock, BN3_BEFORE_LOCK,
            "fixture has a packages section"
        );

        for (manifest_key, lock) in [
            (true, BN3_BEFORE_LOCK),
            (false, mirrored_lock.as_str()),
            (true, mirrored_lock.as_str()),
        ] {
            let fx = fixture_with(lock, "node_modules/left-pad").await;
            if manifest_key {
                tokio::fs::write(fx.root().join("package.json"), with_manifest_key(BN3_PKG))
                    .await
                    .unwrap();
            }
            let (planned, looped) = preflight_then_vendor(&fx).await;
            assert_eq!(planned, Err("vendor_lock_entry_unsupported"));
            assert_eq!(looped, Err("vendor_lock_entry_unsupported"));
            let detail = expect_refused(fx.vendor(true).await, "vendor_lock_entry_unsupported");
            assert!(
                detail.contains(key) && detail.contains("bun patch"),
                "{detail}"
            );
            assert_eq!(fx.read_lock().await, lock, "refusal writes nothing");
            assert!(!fx.root().join(".socket/vendor").exists());
        }

        // A patch for another version of the package does not gate this one.
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        tokio::fs::write(
            fx.root().join("package.json"),
            with_manifest_key(BN3_PKG).replace(key, "left-pad@1.2.0"),
        )
        .await
        .unwrap();
        let (result, _, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
    }

    /// REGRESSION (#1019): after a hosted or vendored rewire, Bun 1.4 keys a
    /// `bun patch` by the tarball the package resolves to. Vendoring onto a
    /// new uuid (a takeover, or a superseding re-run) would orphan that key
    /// just as it would a registry one, so it refuses the same way.
    #[tokio::test]
    async fn user_bun_patch_keyed_by_resolution_refuses_before_any_write() {
        let registry_line = r#""left-pad": ["left-pad@1.3.0", "", {}, "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="],"#;
        let with_key = |key: &str| {
            let mut manifest: Value = serde_json::from_str(BN3_PKG).unwrap();
            manifest["patchedDependencies"] = serde_json::json!({ key: "patches/x.patch" });
            serde_json::to_string_pretty(&manifest).unwrap()
        };
        for resolution in [
            "https://patch.socket.dev/patch/npm/left-pad/1.3.0/tok/old/left-pad-1.3.0.tgz",
            ".socket/vendor/npm/00000000-0000-4000-8000-000000000000/left-pad-1.3.0.tgz",
        ] {
            let key = format!("left-pad@{resolution}");
            let lock = BN3_BEFORE_LOCK.replace(
                registry_line,
                &format!(r#""left-pad": ["{key}", {{}}, "sha512-OLD=="],"#),
            );
            assert_ne!(lock, BN3_BEFORE_LOCK, "the fixture line must be replaced");
            let fx = fixture_with(&lock, "node_modules/left-pad").await;
            tokio::fs::write(fx.root().join("package.json"), with_key(&key))
                .await
                .unwrap();
            let (planned, looped) = preflight_then_vendor(&fx).await;
            assert_eq!(planned, Err("vendor_lock_entry_unsupported"), "{key}");
            assert_eq!(looped, Err("vendor_lock_entry_unsupported"), "{key}");
            let detail = expect_refused(fx.vendor(true).await, "vendor_lock_entry_unsupported");
            assert!(
                detail.contains(&key) && detail.contains("resolves to"),
                "{detail}"
            );
            assert_eq!(fx.read_lock().await, lock, "refusal writes nothing");
            assert!(!fx.root().join(".socket/vendor").exists());

            // Over a registry lock too: a takeover checks after reverting
            // the wiring the key names, so it fails closed.
            let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
            tokio::fs::write(fx.root().join("package.json"), with_key(&key))
                .await
                .unwrap();
            expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        }

        // The key for this run's own tarball (an in-sync re-run) moves
        // nothing, so it vendors; reverting that wiring then warns that the
        // patch stops applying, and still reverts.
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let key = format!("left-pad@{}", fx.rel_tgz());
        tokio::fs::write(fx.root().join("package.json"), with_key(&key))
            .await
            .unwrap();
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let outcome = revert_bun(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let dropped = outcome
            .warnings
            .iter()
            .find(|w| w.code == PATCHED_DEPENDENCY_DROPPED)
            .unwrap_or_else(|| panic!("{:?}", outcome.warnings));
        assert!(dropped.detail.contains(&key), "{}", dropped.detail);
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK, "lock byte-restored");
    }

    /// REGRESSION (#367), `bun.lockb`: the binary lock has no text mirror,
    /// so the root manifest's `patchedDependencies` alone gates vendoring.
    #[tokio::test]
    async fn binary_user_bun_patch_refuses_before_any_write() {
        let fx = fixture_with("", "node_modules/is-number").await;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/bun-lockb-bundled/both");
        tokio::fs::remove_file(fx.root().join(BUN_LOCK))
            .await
            .unwrap();
        tokio::fs::copy(dir.join("bun.lockb"), fx.root().join("bun.lockb"))
            .await
            .unwrap();
        tokio::fs::write(
            fx.root().join("package.json"),
            r#"{"name":"p","version":"1.0.0","dependencies":{"@bh/bund":"1.0.0","is-number":"7.0.0"},"patchedDependencies":{"is-number@7.0.0":"patches/is-number@7.0.0.patch"}}"#,
        )
        .await
        .unwrap();
        let before = tokio::fs::read(fx.root().join("bun.lockb")).await.unwrap();
        let packages = [("pkg:npm/is-number@7.0.0", &fx.record)];
        assert_eq!(
            preflight_packages(fx.root(), &packages).await,
            vec![Err("vendor_lock_entry_unsupported")]
        );
        let blobs = fx.root().join(".socket/blobs");
        let outcome = crate::vendor::test_support::vendor_bun(
            "pkg:npm/is-number@7.0.0",
            &fx.installed,
            fx.root(),
            &fx.record,
            &PatchSources::blobs_only(&blobs),
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        let detail = expect_refused(outcome, "vendor_lock_entry_unsupported");
        assert!(detail.contains("is-number@7.0.0"), "{detail}");
        assert_eq!(
            tokio::fs::read(fx.root().join("bun.lockb")).await.unwrap(),
            before,
            "refusal writes nothing"
        );
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// Vendor `purl` from `fx`.
    async fn vendor_purl(fx: &Fixture, purl: &str) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        crate::vendor::test_support::vendor_bun(
            purl,
            &fx.installed,
            fx.root(),
            &fx.record,
            &PatchSources::blobs_only(&blobs),
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await
    }

    /// Vendor `purl` from `fx` and return the run's
    /// `vendor_bun_default_trust_lost` details.
    async fn trust_lost_details(fx: &Fixture, purl: &str) -> Vec<String> {
        let (result, _, warnings) = expect_done(vendor_purl(fx, purl).await);
        assert!(result.success, "{:?}", result.error);
        warnings
            .into_iter()
            .filter(|w| w.code == "vendor_bun_default_trust_lost")
            .map(|w| w.detail)
            .collect()
    }

    /// REGRESSION (#371): from Bun 1.3.5 on, Bun's default trusted list
    /// applies only to packages resolved from the npm registry, so a
    /// default-trusted package vendored to a local tarball has its install
    /// scripts skipped with exit 0. Vendoring refuses to take such a
    /// package off the registry, before any write, unless the project
    /// declares `trustedDependencies` (package.json, or bun.lock's mirror),
    /// which decides trust by name alone. One an earlier run already
    /// vendored keeps its wiring and the warning.
    #[tokio::test]
    async fn default_trusted_package_is_not_taken_off_the_registry() {
        let lock = BN3_BEFORE_LOCK.replace("left-pad", "simple-git-hooks");
        let purl = "pkg:npm/simple-git-hooks@1.3.0";
        let fx = fixture_with(&lock, "node_modules/simple-git-hooks").await;
        let detail = expect_refused(
            vendor_purl(&fx, purl).await,
            "vendor_bun_default_trust_refused",
        );
        assert!(
            detail.contains("simple-git-hooks@1.3.0")
                && detail.contains("trustedDependencies")
                && detail.contains("stays UNPATCHED"),
            "{detail}"
        );
        assert_eq!(fx.read_lock().await, lock, "refused before any write");
        assert!(!fx.root().join(".socket/vendor").exists());

        // Vendored while the project declared its trust, which it then
        // dropped: the wiring stays, the in-sync re-run says what it costs.
        let declared = BN3_PKG.replacen(
            "\"version\": \"1.0.0\",",
            "\"version\": \"1.0.0\",\n  \"trustedDependencies\": [\"simple-git-hooks\"],",
            1,
        );
        assert_ne!(declared, BN3_PKG);
        tokio::fs::write(fx.root().join("package.json"), &declared)
            .await
            .unwrap();
        assert!(trust_lost_details(&fx, purl).await.is_empty());
        let vendored = fx.read_lock().await;
        assert!(vendored.contains(".socket/vendor/npm/"), "{vendored}");
        tokio::fs::write(fx.root().join("package.json"), BN3_PKG)
            .await
            .unwrap();
        let lost = trust_lost_details(&fx, purl).await;
        assert_eq!(lost.len(), 1, "{lost:?}");
        assert!(
            lost[0].contains("simple-git-hooks@1.3.0") && lost[0].contains("trustedDependencies"),
            "{}",
            lost[0]
        );
        assert_eq!(fx.read_lock().await, vendored, "in sync");

        // A second copy the lock resolves from the registry (a later
        // re-resolve nests one) is vendored beside the first: Bun trusts
        // by name, so the first already took the default trust from both.
        let second = "    \"haspad/simple-git-hooks\": [\"simple-git-hooks@1.3.0\", \"\", {}, \"sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==\"],\n  }\n}\n";
        let with_second = vendored.replacen("  }\n}\n", second, 1);
        assert_ne!(with_second, vendored, "replacement must hit");
        tokio::fs::write(fx.root().join(BUN_LOCK), &with_second)
            .await
            .unwrap();
        let (result, _, warnings) = expect_done(vendor_purl(&fx, purl).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_bun_default_trust_lost"),
            "{warnings:?}"
        );
        let rewired = fx.read_lock().await;
        assert_eq!(
            rewired.matches(".socket/vendor/npm/").count(),
            2,
            "both copies resolve to the vendored tarball: {rewired}"
        );

        let mirrored = lock.replacen(
            "  \"packages\": {",
            "  \"trustedDependencies\": [\n    \"simple-git-hooks\",\n  ],\n  \"packages\": {",
            1,
        );
        assert_ne!(mirrored, lock);
        // Bun takes the list from package.json: a copy left only in the
        // lock keeps no script running, so a manifest that can be read and
        // declares none still refuses. The mirror stands in only when the
        // manifest cannot be read.
        let fx = fixture_with(&mirrored, "node_modules/simple-git-hooks").await;
        expect_refused(
            vendor_purl(&fx, purl).await,
            "vendor_bun_default_trust_refused",
        );
        tokio::fs::remove_file(fx.root().join("package.json"))
            .await
            .unwrap();
        assert!(trust_lost_details(&fx, purl).await.is_empty());

        let fx = fixture_with(&lock, "node_modules/simple-git-hooks").await;
        tokio::fs::write(
            fx.root().join("package.json"),
            BN3_PKG.replacen(
                "\"version\": \"1.0.0\",",
                "\"version\": \"1.0.0\",\n  \"trustedDependencies\": [],",
                1,
            ),
        )
        .await
        .unwrap();
        assert!(trust_lost_details(&fx, purl).await.is_empty());

        // A package off the default list keeps the plain run quiet.
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        assert!(trust_lost_details(&fx, "pkg:npm/left-pad@1.3.0")
            .await
            .is_empty());
    }

    /// REGRESSION (#371), `bun.lockb`: the binary lock has no text mirror,
    /// so the root manifest's `trustedDependencies` alone decides whether
    /// the registry record may be vendored. Real Bun 1.4.2 fixture:
    /// `simple-git-hooks` is on the default list.
    #[tokio::test]
    async fn binary_default_trusted_package_is_not_taken_off_the_registry() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/bun-lockb-trusted");
        let manifest = std::fs::read_to_string(dir.join("package.json")).unwrap();
        let declared = manifest.replacen(
            "\"private\": true,",
            "\"private\": true,\n  \"trustedDependencies\": [\"simple-git-hooks\"],",
            1,
        );
        assert_ne!(declared, manifest);
        let purl = "pkg:npm/simple-git-hooks@2.11.1";
        for (manifest, refused) in [(&manifest, true), (&declared, false)] {
            let fx = fixture_with("", "node_modules/simple-git-hooks").await;
            tokio::fs::remove_file(fx.root().join(BUN_LOCK))
                .await
                .unwrap();
            tokio::fs::copy(dir.join("bun.lockb"), fx.root().join("bun.lockb"))
                .await
                .unwrap();
            tokio::fs::write(fx.root().join("package.json"), manifest)
                .await
                .unwrap();
            if refused {
                let detail = expect_refused(
                    vendor_purl(&fx, purl).await,
                    "vendor_bun_default_trust_refused",
                );
                assert!(detail.contains("simple-git-hooks@2.11.1"), "{detail}");
                assert_eq!(
                    tokio::fs::read(fx.root().join("bun.lockb")).await.unwrap(),
                    std::fs::read(dir.join("bun.lockb")).unwrap(),
                    "refused before any write"
                );
                assert!(!fx.root().join(".socket/vendor").exists());
            } else {
                assert!(trust_lost_details(&fx, purl).await.is_empty());
                // Trust dropped after vendoring: the wiring stays, warned.
                tokio::fs::write(
                    fx.root().join("package.json"),
                    std::fs::read_to_string(dir.join("package.json")).unwrap(),
                )
                .await
                .unwrap();
                assert_eq!(trust_lost_details(&fx, purl).await.len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn unparseable_entry_line_fails_closed_before_any_write() {
        for bad in [
            "    \"left-pad\": [\"left-pad@1.3.0\", \"\", {},", // unterminated
            "    \"left-pad\": {\"not\": \"a tuple\"},",        // not an array
            "    bare-key: [\"x@1\", \"\", {}, \"sha\"],",      // unquoted key
        ] {
            let lock = BN3_BEFORE_LOCK.replace(
                "    \"left-pad\": [\"left-pad@1.3.0\", \"\", {}, \"sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==\"],",
                bad,
            );
            assert_ne!(lock, BN3_BEFORE_LOCK, "replacement must hit");
            let fx = fixture_with(&lock, "node_modules/left-pad").await;
            let detail = expect_refused(
                fx.vendor(false).await,
                "vendor_lockfile_version_unsupported",
            );
            assert!(detail.contains("packages section"), "{detail}");
            assert_eq!(fx.read_lock().await, lock, "fail-closed: lock untouched");
            assert!(
                !fx.root().join(".socket/vendor").exists(),
                "nothing staged/packed"
            );
        }
    }

    #[tokio::test]
    async fn missing_lock_and_unsupported_version_are_refused() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        tokio::fs::remove_file(fx.root().join(BUN_LOCK))
            .await
            .unwrap();
        let detail = expect_refused(fx.vendor(false).await, "vendor_lockfile_missing");
        assert!(detail.contains("bun install"), "{detail}");

        let lock = BN3_BEFORE_LOCK.replace("\"lockfileVersion\": 1,", "\"lockfileVersion\": 4,");
        let fx = fixture_with(&lock, "node_modules/left-pad").await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(detail.contains("lockfileVersion 4"), "{detail}");
    }

    /// bun >= 1.4 writes `"lockfileVersion": 2` over the SAME emitted grammar
    /// (the bump gates stricter parse checks, not new entry shapes), so
    /// vendoring must proceed exactly as on a v1 lock, and the version line
    /// must survive verbatim.
    #[tokio::test]
    async fn lock_v2_vendors_like_v1() {
        let lock = BN3_BEFORE_LOCK.replace("\"lockfileVersion\": 1,", "\"lockfileVersion\": 2,");
        assert_ne!(lock, BN3_BEFORE_LOCK, "replacement must hit");
        let fx = fixture_with(&lock, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some(), "the vendor run must record an entry");
        let rewritten = fx.read_lock().await;
        assert!(
            rewritten.contains("\"lockfileVersion\": 2,"),
            "the version line must be preserved verbatim: {rewritten}"
        );
        assert!(
            rewritten.contains(".socket/vendor/npm/"),
            "the packages entry must point at the vendored tarball: {rewritten}"
        );
    }

    /// bun >= 1.4 writes `"lockfileVersion": 3` when package.json has a
    /// nested override or a yarn-style path resolution. Only the head
    /// differs (`overrides` holds nested objects); the packages grammar is
    /// the v2 one, so vendoring proceeds and both the version line and the
    /// nested head survive verbatim, and a revert restores the lock.
    #[tokio::test]
    async fn lock_v3_with_nested_overrides_vendors_like_v2() {
        const NESTED: &str =
            "  \"overrides\": {\n    \"rc\": {\n      \"left-pad\": \"1.3.0\",\n    },\n  },\n";
        let lock = BN3_BEFORE_LOCK
            .replace("\"lockfileVersion\": 1,", "\"lockfileVersion\": 3,")
            .replace("  \"packages\": {", &format!("{NESTED}  \"packages\": {{"));
        assert!(lock.contains(NESTED), "replacement must hit: {lock}");
        let fx = fixture_with(&lock, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some(), "the vendor run must record an entry");
        let rewritten = fx.read_lock().await;
        assert!(
            rewritten.contains("\"lockfileVersion\": 3,") && rewritten.contains(NESTED),
            "the version line and the nested overrides head must be preserved verbatim: \
             {rewritten}"
        );
        assert!(
            rewritten.contains(".socket/vendor/npm/"),
            "the packages entry must point at the vendored tarball: {rewritten}"
        );
    }

    /// The lock must pin the vendored tarball to that tarball's own sha512.
    /// With any other digest Bun does not install it: a cold install fails
    /// the integrity check and Bun 1.4, which keys its cache by the pin,
    /// installs whatever cached tarball has that digest. `vendor --check`
    /// names it and `vex` does not attest it; the digest-less tuple Bun
    /// 1.1.39 to 1.3.9 re-save carries no pin to be wrong.
    #[tokio::test]
    async fn a_lock_pin_that_is_not_the_artifacts_is_reported() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        assert_eq!(lock_pin_mismatch(&entry, fx.root()).await, None);
        assert_eq!(
            crate::vendor::npm_flavor::check_npm_wiring(&entry, fx.root()).await,
            Ok(())
        );
        assert_eq!(
            crate::vendor::verify::verify_vendored_patch_record(fx.root(), &entry, &fx.record)
                .await,
            Ok(()),
            "the tarball vendoring packs passes the strict reader"
        );

        let wired = fx.read_lock().await;
        let pin = fx.actual_integrity().await;
        assert!(wired.contains(&pin), "{wired}");
        let other = format!("sha512-{}==", "B".repeat(86));
        tokio::fs::write(fx.root().join(BUN_LOCK), wired.replace(&pin, &other))
            .await
            .unwrap();
        let detail = lock_pin_mismatch(&entry, fx.root())
            .await
            .expect("a foreign pin is a mismatch");
        assert!(
            detail.contains("bun.lock pins") && detail.contains(&fx.rel_tgz()),
            "{detail}"
        );
        assert_eq!(
            crate::vendor::npm_flavor::check_npm_wiring(&entry, fx.root()).await,
            Err(detail)
        );

        // A pin under another algorithm is not one vendoring wrote.
        tokio::fs::write(
            fx.root().join(BUN_LOCK),
            wired.replace(&pin, "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk="),
        )
        .await
        .unwrap();
        assert!(lock_pin_mismatch(&entry, fx.root()).await.is_some());

        // The 2-tuple an older Bun re-saves has no pin.
        let digestless = wired.replace(&format!(", \"{pin}\"]"), "]");
        assert_ne!(digestless, wired, "replacement must hit");
        tokio::fs::write(fx.root().join(BUN_LOCK), digestless)
            .await
            .unwrap();
        assert_eq!(lock_pin_mismatch(&entry, fx.root()).await, None);
    }

    /// npm-family installers strip the first path segment whatever it is,
    /// so a tarball holding the patched file under `package/` and the
    /// original under another root installs the original. The committed
    /// tarball is read as they extract it: one that is not in the shape
    /// vendoring writes does not verify.
    #[tokio::test]
    async fn a_tarball_with_a_second_root_does_not_verify() {
        use std::io::Read as _;
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let path = fx.root().join(fx.rel_tgz());
        let tgz = tokio::fs::read(&path).await.unwrap();

        let mut out = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&tgz[..]));
        for member in archive.entries().unwrap() {
            let mut member = member.unwrap();
            let header = member.header().clone();
            let mut data = Vec::new();
            member.read_to_end(&mut data).unwrap();
            out.append(&header, &data[..]).unwrap();
        }
        let original = b"module.exports = 'unpatched';\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(original.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        out.append_data(&mut header, "other-root/index.js", &original[..])
            .unwrap();
        let tampered = out.into_inner().unwrap().finish().unwrap();
        tokio::fs::write(&path, &tampered).await.unwrap();

        assert_eq!(
            crate::vendor::verify::verify_vendored_patch_record(fx.root(), &entry, &fx.record)
                .await,
            Err("vendor_artifact_non_canonical".to_string())
        );
    }

    #[tokio::test]
    async fn rerun_is_in_sync_and_byte_stable() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some());
        let lock_first = fx.read_lock().await;
        let tgz_first = tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert!(entry.is_none(), "in-sync re-run records nothing");
        assert!(
            result
                .files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "{:?}",
            result.files_verified
        );
        assert_eq!(fx.read_lock().await, lock_first, "lock byte-stable");
        assert_eq!(
            tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap(),
            tgz_first,
            "tarball byte-identical across re-runs"
        );
    }

    /// #920: the `package.json` advisory is emitted once, by the run that
    /// wires — an in-sync re-run of a manifest-rewriting patch is a quiet
    /// AlreadyPatched.
    #[tokio::test]
    async fn manifest_rewriting_rerun_is_in_sync_without_the_manifest_warning() {
        let mut fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let before: &[u8] = br#"{"name":"left-pad","version":"1.3.0"}"#;
        let after: &[u8] = br#"{"name":"left-pad","version":"1.3.0","sideEffects":false}"#;
        let after_hash = compute_git_sha256_from_bytes(after);
        tokio::fs::write(fx.root().join(".socket/blobs").join(&after_hash), after)
            .await
            .unwrap();
        fx.record.files.insert(
            "package/package.json".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(before),
                after_hash,
                mode: None,
            },
        );
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success && entry.is_some(), "{:?}", result.error);
        let manifest_warnings = |w: &[VendorWarning]| {
            w.iter()
                .filter(|w| w.code.starts_with("vendor_dep_manifest"))
                .count()
        };
        assert_eq!(manifest_warnings(&warnings), 1, "{warnings:?}");

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success && entry.is_none(), "{:?}", result.error);
        assert_eq!(manifest_warnings(&warnings), 0, "{warnings:?}");
    }

    // ── lockfileVersion 0 + workspace locks: real per-version grammar ─────
    //
    // Provenance (real `bun install --save-text-lockfile` output on a root +
    // `packages/consumer` workspace project):
    //   bun 1.1.45 (v0): no `configVersion` line; the root's workspace dep
    //     is spelled as a bare path (`"consumer": "packages/consumer"`);
    //     the member's packages entry is a 2-TUPLE carrying its deps object
    //     (`{}` when dep-less).
    //   bun 1.3.14 (v1) / 1.4.2 (v2): `configVersion: 1`; `workspace:*`;
    //     the 1-tuple `["consumer@workspace:packages/consumer"]`.
    // Entries are separated by a blank line. Registry 4-tuples are
    // grammar-identical across 0/1/2.

    /// Re-head a BN3 lock (before or after) as `lockfileVersion`: the
    /// integer, and — on 0 — no `configVersion` line.
    fn as_lock_version(base: &str, version: u64) -> String {
        let lock = base.replace(
            "\"lockfileVersion\": 1,",
            &format!("\"lockfileVersion\": {version},"),
        );
        if version == 0 {
            lock.replace("  \"configVersion\": 1,\n", "")
        } else {
            lock
        }
    }

    /// The `packages` entry bun writes for the `consumer` workspace member
    /// at `lockfileVersion`.
    fn workspace_entry_line(version: u64) -> &'static str {
        if version == 0 {
            "    \"consumer\": [\"consumer@workspace:packages/consumer\", { \"dependencies\": { \"left-pad\": \"1.3.0\" } }],"
        } else {
            "    \"consumer\": [\"consumer@workspace:packages/consumer\"],"
        }
    }

    /// Add the `consumer` workspace member to a BN3-shaped lock the way bun
    /// of that `lockfileVersion` spells it (root dep + first packages entry
    /// + blank-line separator). Works on a pre- or post-vendor lock.
    fn with_workspace_member(base: &str, version: u64) -> String {
        let root_dep = if version == 0 {
            "packages/consumer"
        } else {
            "workspace:*"
        };
        let lock = base
            .replace(
                "        \"left-pad\": \"1.3.0\",",
                &format!("        \"consumer\": \"{root_dep}\",\n        \"left-pad\": \"1.3.0\","),
            )
            .replace(
                "  \"packages\": {\n",
                &format!("  \"packages\": {{\n{}\n\n", workspace_entry_line(version)),
            );
        assert_ne!(lock, base, "the workspace splice must hit");
        lock
    }

    /// A BN3 lock re-spelled as a `lockfileVersion` workspace lock.
    fn as_workspace_lock(base: &str, version: u64) -> String {
        with_workspace_member(&as_lock_version(base, version), version)
    }

    /// The converging remedy: names the lock's version, says to DELETE the
    /// lock (an in-place `bun install` keeps the version), and offers
    /// hosted mode in a VERSION-SPECIFIC tail — hosted accepts a v1
    /// workspace lock as-is but refuses a v0 one, so the v0 tail must say
    /// to re-lock with Bun >= 1.2 first instead of sending the user into a
    /// second refusal.
    fn assert_workspace_remedy(detail: &str, version: u64) {
        assert!(detail.contains("Bun releases before 1.4"), "{detail}");
        assert!(
            detail.contains(&format!("lockfileVersion-{version} lock")),
            "the detail must name the actual version integer: {detail}"
        );
        assert!(detail.contains("delete bun.lock"), "{detail}");
        assert!(
            detail.contains("in-place `bun install` keeps the existing lockfileVersion"),
            "{detail}"
        );
        let tail = if version == 0 {
            "— or delete bun.lock, re-lock with Bun >= 1.2 (which writes lockfileVersion 1) and \
             use `--mode hosted`"
        } else {
            "— or use `--mode hosted`, which accepts version-1 workspace locks"
        };
        assert!(
            detail.ends_with(tail),
            "v{version}: the hosted alternative must be version-specific:\n{detail}"
        );
        if version == 0 {
            assert!(
                !detail.contains("accepts version-1"),
                "a v0 lock must not be told hosted accepts it as-is: {detail}"
            );
        }
        assert!(
            !detail.contains("upgrade to Bun"),
            "the non-converging remedy must be gone: {detail}"
        );
    }

    /// Fresh vendoring on a workspace lock: lockfileVersion 0 and 1 refuse
    /// BEFORE any write (preflight and engine alike) with the converging
    /// remedy; 2 vendors byte-exactly — the workspace line survives — and
    /// reverts byte-exactly.
    #[tokio::test]
    async fn legacy_workspace_tarballs_refuse_before_writes() {
        for version in [0u64, 1, 2] {
            let lock = as_workspace_lock(BN3_BEFORE_LOCK, version);
            let fx = fixture_with(&lock, "node_modules/left-pad").await;
            if version < 2 {
                let (code, detail) = preflight_vendor(fx.root()).await.unwrap_err();
                assert_eq!(code, "vendor_bun_workspace_unsupported", "v{version}");
                assert_workspace_remedy(&detail, version);
                let detail =
                    expect_refused(fx.vendor(false).await, "vendor_bun_workspace_unsupported");
                assert_workspace_remedy(&detail, version);
                assert_eq!(
                    fx.read_lock().await,
                    lock,
                    "v{version}: refusal writes nothing"
                );
                assert!(!fx.root().join(".socket/vendor").exists(), "v{version}");
            } else {
                assert!(preflight_vendor(fx.root()).await.is_ok());
                let (result, entry, _) = expect_done(fx.vendor(false).await);
                assert!(result.success, "{:?}", result.error);
                let entry = entry.expect("success carries a ledger entry");
                assert_eq!(
                    fx.read_lock().await,
                    as_workspace_lock(BN3_AFTER_LOCK, version)
                        .replace(SPIKE_INTEGRITY, &fx.actual_integrity().await),
                    "the BN3 transform byte-for-byte, workspace line intact"
                );
                let outcome = revert_bun(&entry, fx.root(), false).await;
                assert!(outcome.success, "{:?}", outcome.error);
                assert!(lock_warnings(&outcome).is_empty(), "{:?}", outcome.warnings);
                assert_eq!(
                    fx.read_lock().await,
                    lock,
                    "revert byte-restores the workspace lock"
                );
            }
        }
    }

    /// Fresh vendor on a v0/v1 workspace lock — a `Registry` target instance,
    /// so the run WOULD write a new local-tarball tuple — still refuses,
    /// even when a stale uuid dir already sits under `.socket/vendor/`
    /// (classification is by lock tuple, never by artifact presence).
    #[tokio::test]
    async fn fresh_vendor_on_v1_workspace_lock_still_refuses() {
        for version in [0u64, 1] {
            let lock = as_workspace_lock(BN3_BEFORE_LOCK, version);
            let fx = fixture_with(&lock, "node_modules/left-pad").await;
            let stale_dir = fx.root().join(format!(".socket/vendor/npm/{UUID}"));
            tokio::fs::create_dir_all(&stale_dir).await.unwrap();
            let detail = expect_refused(fx.vendor(false).await, "vendor_bun_workspace_unsupported");
            assert_workspace_remedy(&detail, version);
            assert_eq!(
                fx.read_lock().await,
                lock,
                "v{version}: refusal writes nothing"
            );
            assert!(
                !fx.root().join(fx.rel_tgz()).exists(),
                "v{version}: nothing staged or packed"
            );
        }
    }

    /// The upgrade shape the gate must not regress: a plain v0/v1 lock
    /// vendored (as every earlier release did), then the user adds a
    /// workspace member and runs `bun install` in place — bun keeps the
    /// version and leaves the vendored tuple byte-identical (verified with
    /// bun 1.3.14). Returns the fixture, its ledger entry and the resulting
    /// workspace lock text.
    async fn vendored_then_workspace_added(version: u64) -> (Fixture, VendorEntry, String) {
        let fx = fixture_with(
            &as_lock_version(BN3_BEFORE_LOCK, version),
            "node_modules/left-pad",
        )
        .await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "v{version}: {:?}", result.error);
        let entry = entry.expect("fresh vendor records an entry");
        let lock = with_workspace_member(&fx.read_lock().await, version);
        tokio::fs::write(fx.root().join(BUN_LOCK), &lock)
            .await
            .unwrap();
        (fx, entry, lock)
    }

    /// A BN3 lock as Bun 1.4 migrates it from a vendored workspace
    /// `bun.lockb` (#803): a `consumer` member the root depends on, spelled
    /// with the member path the binary normalization wrote (`literal`).
    fn migrated_workspace_lock(base: &str, version: u64, literal: &str) -> String {
        let lock = base
            .replace(
                "        \"left-pad\": \"1.3.0\",\n      },\n    },\n",
                &format!(
                    "        \"consumer\": \"{literal}\",\n        \"left-pad\": \"1.3.0\",\n      \
                     }},\n    }},\n    \"packages/consumer\": {{\n      \"name\": \"consumer\",\n      \
                     \"version\": \"1.0.0\",\n    }},\n"
                ),
            )
            .replace(
                "  \"packages\": {\n",
                &format!("  \"packages\": {{\n{}\n\n", workspace_entry_line(version)),
            );
        assert!(
            lock.contains("packages/consumer\": {"),
            "the splice must hit"
        );
        lock
    }

    async fn write_workspace_manifests(fx: &Fixture) {
        tokio::fs::write(
            fx.root().join("package.json"),
            r#"{"name":"bn3-lockonly","workspaces":["packages/*"],"dependencies":{"consumer":"workspace:*","left-pad":"1.3.0"}}"#,
        )
        .await
        .unwrap();
        let member = fx.root().join("packages/consumer");
        tokio::fs::create_dir_all(&member).await.unwrap();
        tokio::fs::write(
            member.join("package.json"),
            r#"{"name":"consumer","version":"1.0.0"}"#,
        )
        .await
        .unwrap();
    }

    /// #803: a vendored workspace `bun.lockb` that Bun 1.4 migrated to
    /// text carries the member path as the literal. The in-sync re-run (the
    /// only vendored write a text workspace lock admits) restores the
    /// manifest's `workspace:` literal without a record, and a revert keeps
    /// Bun's own spelling.
    #[tokio::test]
    async fn migrated_workspace_path_literal_is_healed_on_rerun() {
        for version in [1u64, 2] {
            let fx = fixture_with(
                &as_lock_version(BN3_BEFORE_LOCK, version),
                "node_modules/left-pad",
            )
            .await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "v{version}: {:?}", result.error);
            let entry = entry.expect("fresh vendor records an entry");
            write_workspace_manifests(&fx).await;
            let wired = fx.read_lock().await;
            let migrated = migrated_workspace_lock(&wired, version, "packages/consumer");
            tokio::fs::write(fx.root().join(BUN_LOCK), &migrated)
                .await
                .unwrap();

            let (result, rerun_entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "v{version}: {:?}", result.error);
            assert!(
                rerun_entry.is_none(),
                "v{version}: in-sync re-run records nothing"
            );
            assert_eq!(
                fx.read_lock().await,
                migrated_workspace_lock(&wired, version, "workspace:*"),
                "v{version}: only the literal is healed"
            );

            let outcome = revert_bun(&entry, fx.root(), false).await;
            assert!(outcome.success, "v{version}: {outcome:?}");
            assert_eq!(
                fx.read_lock().await,
                migrated_workspace_lock(
                    &as_lock_version(BN3_BEFORE_LOCK, version),
                    version,
                    "workspace:*"
                ),
                "v{version}: the registry tuple is back, Bun's literal kept"
            );
        }
    }

    /// Every matching instance is already ours: the in-sync re-run must
    /// synthesize AlreadyPatched (exit-0 `already_vendored` upstream), not
    /// refuse — the lock already carries the local tuple whatever this run
    /// does. The project-level preflight still refuses (it cannot see
    /// per-purl state; the CLI exempts already-vendored purls before it).
    #[tokio::test]
    async fn in_sync_rerun_on_v1_workspace_lock_is_already_patched_not_refused() {
        for version in [0u64, 1] {
            let (fx, _entry, lock) = vendored_then_workspace_added(version).await;
            assert_eq!(
                preflight_vendor(fx.root()).await.unwrap_err().0,
                "vendor_bun_workspace_unsupported",
                "v{version}: the project-level gate stays blanket"
            );
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "v{version}: {:?}", result.error);
            assert!(
                entry.is_none(),
                "v{version}: in-sync re-run records nothing"
            );
            assert!(
                result
                    .files_verified
                    .iter()
                    .all(|v| v.status == VerifyStatus::AlreadyPatched),
                "v{version}: {:?}",
                result.files_verified
            );
            assert_eq!(fx.read_lock().await, lock, "v{version}: lock byte-stable");
        }
    }

    /// `repair` on a missing artifact drives this exact call: the target
    /// instance is `Ours`, so the gate is skipped, the artifact is re-packed
    /// byte-identically and the lock is left alone — instead of refusing and
    /// leaving the lock pointing at a tarball nobody rebuilt.
    #[tokio::test]
    async fn rebuild_on_missing_tarball_on_v1_workspace_lock_succeeds() {
        for version in [0u64, 1] {
            let (fx, _entry, lock) = vendored_then_workspace_added(version).await;
            let tgz_path = fx.root().join(fx.rel_tgz());
            let tgz_bytes = tokio::fs::read(&tgz_path).await.unwrap();
            remove_tree(&fx.root().join(format!(".socket/vendor/npm/{UUID}")))
                .await
                .unwrap();
            assert!(!tgz_path.exists(), "v{version}: setup deletes the artifact");

            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "v{version}: {:?}", result.error);
            assert!(entry.is_none(), "v{version}: the lock needed no edit");
            assert_eq!(
                tokio::fs::read(&tgz_path).await.unwrap(),
                tgz_bytes,
                "v{version}: deterministic rebuild reproduces the recorded bytes"
            );
            assert_eq!(fx.read_lock().await, lock, "v{version}: lock byte-stable");
        }
    }

    /// The CLI's lock-derived exemption mirrors the engine's gate: on the
    /// upgrade shape (vendored, then a workspace member added) every
    /// instance is ours — at the recorded uuid, at a superseding uuid the
    /// ledger has never seen, and in the digest-less 2-tuple spelling — so
    /// the project-level refusal still fires but the purl is exempt; a
    /// fresh registry instance and a purl the lock does not resolve are not.
    #[tokio::test]
    async fn wired_instances_all_ours_mirrors_the_engine_gate() {
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        for version in [0u64, 1] {
            let (fx, entry, lock) = vendored_then_workspace_added(version).await;
            assert_eq!(
                preflight_vendor(fx.root()).await.unwrap_err().0,
                "vendor_bun_workspace_unsupported",
                "v{version}: the project-level gate stays blanket"
            );
            assert_eq!(
                wired_instances_all_ours(fx.root(), PURL).await,
                Ok(true),
                "v{version}: the vendored tuple is ours"
            );
            // Another version of the same package is someone else's edit.
            assert_eq!(
                wired_instances_all_ours(fx.root(), "pkg:npm/left-pad@1.2.0").await,
                Ok(false),
                "v{version}: an unresolved purl is not exempt"
            );
            assert_eq!(
                wired_instances_all_ours(fx.root(), "pkg:pypi/left-pad@1.3.0").await,
                Ok(false),
                "v{version}: a non-npm purl can never be ours"
            );
            // The digest-less re-save (Bun < 1.3.10) is still our wiring.
            let (_, digestless) = digestless_lock(&lock, &entry);
            tokio::fs::write(fx.root().join(BUN_LOCK), &digestless)
                .await
                .unwrap();
            assert_eq!(
                wired_instances_all_ours(fx.root(), PURL).await,
                Ok(true),
                "v{version}: the digest-less 2-tuple is ours"
            );
            // A superseding uuid: the ledger would not match, the lock does.
            let other_uuid = "0a1b2c3d-4e5f-4a7b-8c9d-0e1f2a3b4c5d";
            tokio::fs::write(fx.root().join(BUN_LOCK), lock.replace(UUID, other_uuid))
                .await
                .unwrap();
            assert_eq!(
                wired_instances_all_ours(fx.root(), PURL).await,
                Ok(true),
                "v{version}: any uuid of ours counts"
            );

            // A fresh registry instance is exactly what the gate refuses.
            let fresh = fixture_with(
                &as_workspace_lock(BN3_BEFORE_LOCK, version),
                "node_modules/left-pad",
            )
            .await;
            assert_eq!(
                wired_instances_all_ours(fresh.root(), PURL).await,
                Ok(false),
                "v{version}: a registry tuple would be rewritten"
            );
        }

        // Unreadable or unsupported locks mirror `preflight_vendor`'s codes.
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            wired_instances_all_ours(root.path(), PURL)
                .await
                .unwrap_err()
                .0,
            "vendor_lockfile_missing"
        );
        tokio::fs::write(root.path().join(BUN_LOCK), "{}")
            .await
            .unwrap();
        assert_eq!(
            wired_instances_all_ours(root.path(), PURL)
                .await
                .unwrap_err()
                .0,
            "vendor_lockfile_version_unsupported"
        );
    }

    /// A version-0 head (real bun 1.1.45 shape: no `configVersion`) vendors
    /// with the exact BN3 transform and reverts byte-exactly.
    #[tokio::test]
    async fn lock_v0_vendor_and_revert_preserve_bytes() {
        let lock = as_lock_version(BN3_BEFORE_LOCK, 0);
        let fx = fixture_with(&lock, "node_modules/left-pad").await;
        assert!(preflight_vendor(fx.root()).await.is_ok());
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            fx.read_lock().await,
            as_lock_version(BN3_AFTER_LOCK, 0)
                .replace(SPIKE_INTEGRITY, &fx.actual_integrity().await),
            "the BN3 transform byte-for-byte under a version-0 head"
        );
        let entry = entry.expect("success carries a ledger entry");
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(lock_warnings(&outcome).is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read_lock().await, lock, "lock byte-restored");
    }

    /// The binary-lock readers of the per-purl gate and repair/GC: a lock
    /// the codec rejects is `vendor_bun_lockb_invalid` / an error, and only
    /// LIVE vendored resolutions are listed.
    #[tokio::test]
    async fn binary_lock_readers_refuse_corrupt_locks_and_list_vendor_paths() {
        let root = tempfile::tempdir().unwrap();
        let lockb = root.path().join("bun.lockb");
        tokio::fs::write(&lockb, b"binary").await.unwrap();
        let (code, detail) = wired_instances_all_ours(root.path(), "pkg:npm/left-pad@1.3.0")
            .await
            .unwrap_err();
        assert_eq!(code, "vendor_bun_lockb_invalid");
        assert!(detail.starts_with("cannot parse bun.lockb: "), "{detail}");
        assert!(binary_vendor_paths(root.path()).await.is_err());

        let original = include_bytes!("../../tests/fixtures/bun-lockb/1.1.45/bun.lockb");
        tokio::fs::write(&lockb, original).await.unwrap();
        assert_eq!(
            binary_vendor_paths(root.path()).await.unwrap(),
            Vec::<String>::new()
        );
        let mut lock = super::super::bun_lockb::BunLockb::parse(original).unwrap();
        let package = lock
            .packages()
            .unwrap()
            .into_iter()
            .find(|p| p.version.is_some())
            .unwrap();
        let rel = format!(
            ".socket/vendor/npm/11111111-1111-4111-8111-111111111111/{}-{}.tgz",
            package.name,
            package.version.as_deref().unwrap()
        );
        let integrity = format!("sha512-{}==", "A".repeat(86));
        lock.set_package(package.id, &rel, &integrity).unwrap();
        tokio::fs::write(&lockb, lock.bytes()).await.unwrap();
        assert_eq!(binary_vendor_paths(root.path()).await.unwrap(), vec![rel]);
    }

    #[tokio::test]
    async fn download_preflight_refuses_malformed_bun_locks() {
        let root = tempfile::tempdir().unwrap();
        assert!(preflight_vendor(root.path()).await.is_ok());
        tokio::fs::write(root.path().join("bun.lockb"), b"binary")
            .await
            .unwrap();
        let (code, detail) = preflight_vendor(root.path()).await.unwrap_err();
        assert_eq!(code, "vendor_bun_lockb_invalid");
        assert!(detail.contains("bun.lockb"), "{detail}");
        tokio::fs::write(root.path().join(BUN_LOCK), BN3_BEFORE_LOCK)
            .await
            .unwrap();
        assert!(preflight_vendor(root.path()).await.is_ok());
        tokio::fs::write(root.path().join(BUN_LOCK), "{}")
            .await
            .unwrap();
        assert_eq!(
            preflight_vendor(root.path()).await.unwrap_err().0,
            "vendor_lockfile_version_unsupported"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_preflight_refuses_fifo_without_blocking() {
        let root = tempfile::tempdir().unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(root.path().join(BUN_LOCK))
            .status()
            .unwrap()
            .success());
        let refusal = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            preflight_vendor(root.path()),
        )
        .await
        .expect("Bun preflight must not block on a FIFO")
        .unwrap_err();
        assert_eq!(refusal.0, "vendor_lockfile_missing");
    }

    /// Build a scoped-package fixture and vendor it once (not dry).
    async fn scoped_fixture() -> Fixture {
        let fx = fixture_with(SCOPED_BEFORE_LOCK, "node_modules/@scope/pkg").await;
        tokio::fs::write(
            fx.installed.join("package.json"),
            br#"{"name":"@scope/pkg","version":"1.0.0"}"#,
        )
        .await
        .unwrap();
        fx
    }

    async fn vendor_scoped(fx: &Fixture) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        crate::vendor::test_support::vendor_bun(
            "pkg:npm/@scope/pkg@1.0.0",
            &fx.installed,
            fx.root(),
            &fx.record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn scoped_package_rerun_is_in_sync_not_refused() {
        let fx = scoped_fixture().await;
        let (result, entry, _) = expect_done(vendor_scoped(&fx).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let lock_first = fx.read_lock().await;
        assert!(
            lock_first.contains(&format!(
                "\"@scope/pkg@.socket/vendor/npm/{UUID}/@scope/pkg-1.0.0.tgz\""
            )),
            "vendored spec keeps the scope dir in the leaf: {lock_first}"
        );

        // The in-sync re-run must synthesize AlreadyPatched, not refuse.
        let (result, entry, _) = expect_done(vendor_scoped(&fx).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "in-sync re-run records nothing");
        assert!(
            result
                .files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "{:?}",
            result.files_verified
        );
        assert_eq!(fx.read_lock().await, lock_first, "lock byte-stable");
    }

    #[tokio::test]
    async fn scoped_reserialized_entry_is_still_ours_on_revert() {
        let fx = scoped_fixture().await;
        let (_, entry, _) = expect_done(vendor_scoped(&fx).await);
        let entry = entry.unwrap();

        // Simulate bun re-serializing the line without moving the entry:
        // same key, same tuple, trailing comma dropped. The uuid-ownership
        // fallback (not the byte-exact compare) must still claim it.
        let live = fx.read_lock().await;
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap();
        let reserialized = new_line.strip_suffix(',').unwrap();
        tokio::fs::write(
            fx.root().join(BUN_LOCK),
            live.replacen(new_line, reserialized, 1),
        )
        .await
        .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            lock_warnings(&outcome).is_empty(),
            "an unmoved entry is ours, not drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            fx.read_lock().await,
            SCOPED_BEFORE_LOCK,
            "registry tuple byte-restored"
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// A revert's lock-wiring advisories: every fixture installs a hoisted
    /// `node_modules/left-pad`, whose [`REINSTALL_REQUIRED`] the tests below
    /// that are about the lock leave out.
    fn lock_warnings(outcome: &RevertOutcome) -> Vec<&VendorWarning> {
        outcome
            .warnings
            .iter()
            .filter(|w| w.code != REINSTALL_REQUIRED)
            .collect()
    }

    #[tokio::test]
    async fn dry_run_writes_nothing() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (result, entry, _) = expect_done(fx.vendor(true).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none());
        assert!(result.files_patched.is_empty());

        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK);
        assert!(!fx.root().join(".socket/vendor").exists());
        assert_eq!(
            tokio::fs::read(fx.installed.join("index.js"))
                .await
                .unwrap(),
            ORIG_INDEX,
            "vendor never patches in place"
        );
    }

    #[tokio::test]
    async fn revert_round_trips_the_lock_and_removes_the_artifact() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let tgz_path = fx.root().join(fx.rel_tgz());
        assert!(tgz_path.exists());

        // Dry-run revert touches nothing.
        let outcome = revert_bun(&entry, fx.root(), true).await;
        assert!(outcome.success);
        assert!(tgz_path.exists());
        assert_ne!(fx.read_lock().await, BN3_BEFORE_LOCK);

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        // The hoisted install's copy is the only advisory (#764).
        let codes: Vec<&str> = outcome.warnings.iter().map(|w| w.code).collect();
        assert_eq!(codes, [REINSTALL_REQUIRED], "{:?}", outcome.warnings);
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK, "lock byte-restored");
        assert!(!tgz_path.exists());
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// #764: Bun's hoisted linker keeps `node_modules/<name>` when the lock
    /// entry returns from the vendored tarball to the registry record, so a
    /// plain `bun install` leaves the vendored bytes installed. The revert
    /// says so and names the install that does reinstall (measured on Bun
    /// 1.2.23, 1.3.14 and 1.4.2: `bun install --force` reinstalls and keeps
    /// the lock).
    #[tokio::test]
    async fn revert_warns_that_bun_keeps_a_hoisted_copy() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        // The preview names the same install the real run will: the
        // rollback's generic reinstall note otherwise promises that the
        // next plain install refreshes the tree, which Bun's hoisted
        // linker doesn't do.
        let dry = revert_bun(&entry, fx.root(), true).await;
        assert!(dry.success, "{:?}", dry.error);
        let codes: Vec<&str> = dry.warnings.iter().map(|w| w.code).collect();
        assert_eq!(codes, [REINSTALL_REQUIRED], "{:?}", dry.warnings);
        assert!(
            dry.warnings[0].detail.contains("`bun install --force`"),
            "{}",
            dry.warnings[0].detail
        );

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let w = outcome
            .warnings
            .iter()
            .find(|w| w.code == REINSTALL_REQUIRED)
            .expect("the hoisted copy is reported");
        assert!(w.detail.contains("left-pad@1.3.0"), "{}", w.detail);
        assert!(w.detail.contains("`bun install --force`"), "{}", w.detail);
    }

    /// A preview names no reinstall the wet run would not: with `bun.lock`
    /// gone, or the vendored entry removed (`bun remove`), nothing is
    /// restored and the dry run says so like the wet run, without writing.
    #[tokio::test]
    async fn dry_run_revert_skips_the_advisory_when_nothing_is_restored() {
        for removed_entry in [false, true] {
            let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let lock = fx.root().join(BUN_LOCK);
            if removed_entry {
                let text = tokio::fs::read_to_string(&lock).await.unwrap();
                let kept: Vec<&str> = text
                    .split('\n')
                    .filter(|l| !l.contains(&entry.uuid))
                    .collect();
                tokio::fs::write(&lock, kept.join("\n")).await.unwrap();
            } else {
                tokio::fs::remove_file(&lock).await.unwrap();
            }
            let before = tokio::fs::read(&lock).await.ok();

            let dry = revert_bun(&entry, fx.root(), true).await;
            assert!(dry.success, "{:?}", dry.error);
            assert!(
                dry.warnings.iter().all(|w| w.code != REINSTALL_REQUIRED),
                "removed_entry={removed_entry}: {:?}",
                dry.warnings
            );
            assert_eq!(tokio::fs::read(&lock).await.ok(), before, "dry run wrote");
            let wet = revert_bun(&entry, fx.root(), false).await;
            assert!(
                wet.warnings.iter().all(|w| w.code != REINSTALL_REQUIRED),
                "removed_entry={removed_entry}: {:?}",
                wet.warnings
            );
        }
    }

    /// The isolated linker relinks `node_modules/<name>` to the restored
    /// registry entry, and a project with nothing installed has nothing to
    /// keep: neither warns.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_skips_the_advisory_without_a_hoisted_copy() {
        for isolated in [true, false] {
            let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let modules = fx.root().join("node_modules");
            if isolated {
                let store = modules.join(".bun/left-pad@1.3.0/node_modules/left-pad");
                tokio::fs::create_dir_all(store.parent().unwrap())
                    .await
                    .unwrap();
                tokio::fs::rename(modules.join("left-pad"), &store)
                    .await
                    .unwrap();
                std::os::unix::fs::symlink(&store, modules.join("left-pad")).unwrap();
            } else {
                tokio::fs::remove_dir_all(&modules).await.unwrap();
            }

            let outcome = revert_bun(&entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(
                outcome
                    .warnings
                    .iter()
                    .all(|w| w.code != REINSTALL_REQUIRED),
                "isolated={isolated}: {:?}",
                outcome.warnings
            );
        }
    }

    /// A hoisted tree (no `node_modules/.bun/`) may hold the copy nested
    /// under another package; only an isolated tree proves it absent.
    #[tokio::test]
    async fn stale_hoisted_copies_reads_the_linker_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let purls = ["pkg:npm/@scope/a@1.0.0", "pkg:npm/b@2.0.0"];
        assert!(stale_hoisted_copies(root, purls).await.is_empty());

        tokio::fs::create_dir_all(root.join("node_modules/@scope/a"))
            .await
            .unwrap();
        assert_eq!(
            stale_hoisted_copies(root, purls).await,
            ["@scope/a@1.0.0", "b@2.0.0"]
        );

        tokio::fs::create_dir_all(root.join("node_modules/.bun"))
            .await
            .unwrap();
        assert_eq!(stale_hoisted_copies(root, purls).await, ["@scope/a@1.0.0"]);
    }

    /// bun.lock is a user-owned file we merely edit: the vendor rewrite and
    /// the revert restore must keep its permission bits (a 0600 private lock
    /// must not silently become umask-default 0644).
    #[cfg(unix)]
    #[tokio::test]
    async fn lock_writes_preserve_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let lock_path = fx.root().join(BUN_LOCK);
        tokio::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600))
            .await
            .unwrap();
        let mode = |path: PathBuf| async move {
            tokio::fs::metadata(path)
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert_eq!(
            mode(lock_path.clone()).await,
            0o600,
            "vendor must preserve bun.lock's mode"
        );

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            mode(lock_path).await,
            0o600,
            "revert must preserve bun.lock's mode"
        );
    }

    #[tokio::test]
    async fn revert_allowlist_is_fail_closed() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        // A poisoned ledger names a file outside the allowlist.
        tokio::fs::write(fx.root().join("package.json.bak"), b"precious")
            .await
            .unwrap();
        entry.wiring.push(WiringRecord {
            file: "package.json.bak".to_string(),
            kind: KIND_LOCK_PACKAGE.to_string(),
            action: WiringAction::Rewritten,
            key: Some("left-pad".to_string()),
            original: Some(Value::String("overwritten!".to_string())),
            new: Some(Value::String("x".to_string())),
        });

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("package.json.bak")),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read(fx.root().join("package.json.bak"))
                .await
                .unwrap(),
            b"precious",
            "non-allowlisted file never touched"
        );
        assert_eq!(
            fx.read_lock().await,
            BN3_BEFORE_LOCK,
            "real record still restored"
        );
    }

    /// #1155: `bun update` / `bun add left-pad@1.3.1` moved the vendored
    /// package off its patched version. The vendored version left the lock
    /// graph exactly as after `bun remove`, so the revert has nothing to
    /// restore and the artifact goes once nothing resolves through it,
    /// instead of a drift-keep that `vendor --check` can never clear.
    #[tokio::test]
    async fn revert_after_version_change_drops_the_unreferenced_artifact() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let upgraded_line = "    \"left-pad\": [\"left-pad@1.3.1\", \"\", {}, \"sha512-other==\"],";
        let live = fx.read_lock().await;
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap();
        let upgraded_lock = live.replace(new_line, upgraded_line);
        assert_ne!(upgraded_lock, live, "test setup must move the entry");
        tokio::fs::write(fx.root().join(BUN_LOCK), &upgraded_lock)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_removed"
                    && w.detail.contains("left-pad")
                    && w.detail.contains("1.3.1")),
            "the version change is surfaced: {:?}",
            outcome.warnings
        );
        assert_eq!(
            fx.read_lock().await,
            upgraded_lock,
            "the user's upgraded lock is left byte-identical"
        );
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "nothing resolves through the artifact, so it is removed"
        );
    }

    /// #1155 provenance guard: a version change counts as an upgrade only
    /// for the same package from the same registry field as the pre-vendor
    /// tuple. Another registry or another package name stays drift.
    #[tokio::test]
    async fn revert_keeps_version_change_from_another_registry_as_drift() {
        for moved_line in [
            "    \"left-pad\": [\"left-pad@1.3.1\", \"https://evil.example.com/\", {}, \"sha512-other==\"],",
            "    \"left-pad\": [\"not-left-pad@1.3.1\", \"\", {}, \"sha512-other==\"],",
        ] {
            let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let live = fx.read_lock().await;
            let new_line = entry.wiring[0]
                .new
                .as_ref()
                .and_then(Value::as_str)
                .unwrap();
            let moved_lock = live.replace(new_line, moved_line);
            assert_ne!(moved_lock, live, "test setup must move the entry");
            tokio::fs::write(fx.root().join(BUN_LOCK), &moved_lock)
                .await
                .unwrap();

            let outcome = revert_bun(&entry, fx.root(), false).await;
            assert!(outcome.success, "{moved_line}: {:?}", outcome.error);
            assert!(outcome.drift_skipped(), "{moved_line}: {:?}", outcome.warnings);
            assert!(outcome.kept_artifact, "{moved_line}: {:?}", outcome.warnings);
            assert_eq!(fx.read_lock().await, moved_lock, "left alone");
        }
    }

    /// #1155 provenance guard: an empty registry field means "the default
    /// registry", and a committed bunfig.toml or .npmrc can rebind that.
    /// With either naming a registry, a version change from `""` is not
    /// proven to come from the pre-vendor registry, so it stays drift.
    #[tokio::test]
    async fn revert_keeps_default_registry_upgrade_as_drift_when_the_registry_is_configured() {
        for (file, text) in [
            (
                "bunfig.toml",
                "[install]\nregistry = \"https://evil.example.com/\"\n",
            ),
            (".npmrc", "registry=https://evil.example.com/\n"),
            (
                "bunfig.toml",
                "[install.scopes]\n\"@s\" = \"https://evil.example.com/\"\n",
            ),
        ] {
            let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let upgraded_line =
                "    \"left-pad\": [\"left-pad@1.3.1\", \"\", {}, \"sha512-other==\"],";
            let live = fx.read_lock().await;
            let new_line = entry.wiring[0]
                .new
                .as_ref()
                .and_then(Value::as_str)
                .unwrap();
            tokio::fs::write(
                fx.root().join(BUN_LOCK),
                live.replace(new_line, upgraded_line),
            )
            .await
            .unwrap();
            tokio::fs::write(fx.root().join(file), text).await.unwrap();

            let outcome = revert_bun(&entry, fx.root(), false).await;
            assert!(outcome.success, "{file}: {:?}", outcome.error);
            assert!(outcome.drift_skipped(), "{file}: {:?}", outcome.warnings);
            assert!(outcome.kept_artifact, "{file}: {:?}", outcome.warnings);
        }
    }

    #[tokio::test]
    async fn revert_leaves_drifted_entries_alone_with_warning() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        // The user re-resolved the entry behind our back at the SAME
        // version (a fork tarball). A version change is not drift (#1155);
        // see `revert_after_version_change_drops_the_unreferenced_artifact`.
        let drifted_line =
            "    \"left-pad\": [\"left-pad@https://example.com/left-pad-1.3.0.tgz\", {}],";
        let live = fx.read_lock().await;
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap();
        let drifted_lock = live.replace(new_line, drifted_line);
        assert_ne!(
            drifted_lock, live,
            "test setup must actually drift the entry"
        );
        tokio::fs::write(fx.root().join(BUN_LOCK), &drifted_lock)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted" && w.detail.contains("left-pad")),
            "{:?}",
            outcome.warnings
        );
        assert!(
            fx.read_lock().await.contains(drifted_line),
            "drifted entry left alone"
        );
        // A drift-skip keeps the artifact dir (the drifted
        // entry's recorded original may still be needed later) and says so.
        assert!(
            fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "drift-skip must keep the artifact dir"
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_artifact_kept"),
            "the keep must be surfaced: {:?}",
            outcome.warnings
        );

        // KEEP-GATE LIVENESS: undo the drift (repoint the entry back at the
        // vendored tuple) — the same revert must then complete fully
        // instead of ratcheting the keep forever.
        let healed = fx.read_lock().await.replace(drifted_line, new_line);
        tokio::fs::write(fx.root().join(BUN_LOCK), &healed)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            lock_warnings(&outcome).is_empty(),
            "no drift left after the undo: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK, "lock byte-restored");
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "artifact pruned once the revert converges"
        );
    }

    // ── empty-wiring (reconstructed) revert guard ──────────────────────────

    /// Reshape a vendored entry into what `repair`'s no-ledger
    /// reconstruction persists: same uuid/artifact, EMPTY wiring. With
    /// nothing to replay, revert must refuse (fail-closed) while bun.lock
    /// still resolves through the artifact — dry-run preview included —
    /// still remove a genuinely orphaned artifact, fail closed on an
    /// unreadable lock, and proceed when no lock exists at all.
    #[tokio::test]
    async fn empty_wiring_revert_guards_against_bricking_installs() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        let tgz_path = fx.root().join(fx.rel_tgz());
        let lock_vendored = fx.read_lock().await;

        // Still referenced: refuse, artifact and lock untouched.
        for dry_run in [true, false] {
            let outcome = revert_bun(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "dry_run={dry_run}: must refuse");
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_wiring_unknown_revert_blocked"),
                "{:?}",
                outcome.warnings
            );
            assert!(tgz_path.exists(), "artifact survives the refusal");
            assert_eq!(fx.read_lock().await, lock_vendored, "lock untouched");
        }

        // Unreadable lock (not UTF-8): undeterminable, fail closed.
        tokio::fs::write(fx.root().join(BUN_LOCK), [0xff, 0xfe, b'x'])
            .await
            .unwrap();
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(!outcome.success, "unreadable-lock revert must refuse");
        assert!(tgz_path.exists());

        // Re-locked away from the artifact (provably orphaned): removal
        // proceeds, replaying nothing.
        tokio::fs::write(fx.root().join(BUN_LOCK), BN3_BEFORE_LOCK)
            .await
            .unwrap();
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!tgz_path.exists(), "orphaned artifact removed");
        assert_eq!(
            fx.read_lock().await,
            BN3_BEFORE_LOCK,
            "empty wiring replays nothing"
        );

        // No lock at all: nothing can reference the artifact — proceed.
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        tokio::fs::remove_file(fx.root().join(BUN_LOCK))
            .await
            .unwrap();
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !fx.root().join(fx.rel_tgz()).exists(),
            "no lock, no reference"
        );
    }

    /// `--preserve-state` (`keep_artifact`) with empty wiring: the
    /// deletion-protecting refusal above must be SKIPPED (the fn doc and
    /// composer's reference implementation both promise it — a
    /// preserve-state revert deletes nothing), so the revert completes as
    /// a successful no-op with lock and artifact intact. Dry-run preview
    /// included: it must never advertise a refusal the wet preserve-state
    /// run does not hit.
    #[tokio::test]
    async fn empty_wiring_preserve_state_revert_skips_the_deletion_refusal() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        let tgz_path = fx.root().join(fx.rel_tgz());
        let lock_vendored = fx.read_lock().await;

        for dry_run in [true, false] {
            let outcome = revert_bun_opts(
                &entry,
                fx.root(),
                RevertOpts {
                    dry_run,
                    keep_artifact: true,
                },
            )
            .await;
            assert!(
                outcome.success,
                "dry_run={dry_run}: preserve-state deletes nothing, so the \
                 deletion guard must not fire: {:?}",
                outcome.error
            );
            assert!(lock_warnings(&outcome).is_empty(), "{:?}", outcome.warnings);
            assert!(!outcome.kept_artifact, "preserve-state is not a drift-keep");
            assert!(tgz_path.exists(), "artifact kept");
            assert_eq!(
                fx.read_lock().await,
                lock_vendored,
                "empty wiring replays nothing"
            );
        }
    }

    #[tokio::test]
    async fn revert_refuses_tampered_uuid_fail_closed() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.uuid = "../../x".to_string();
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(!outcome.success, "tampered uuid must fail closed");
    }

    // ── refusal glue: shared npm_common guards bubble through vendor_bun ──

    #[tokio::test]
    async fn unsafe_purl_coordinates_are_refused_before_any_write() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        // `..` fails is_safe_single_segment: a hostile version segment must
        // never reach the lock rewrite or name a path inside the project.
        let outcome = crate::vendor::test_support::vendor_bun(
            "pkg:npm/left-pad@..",
            &fx.installed,
            fx.root(),
            &fx.record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        expect_refused(outcome, "unsafe_coordinates");
        assert_eq!(
            fx.read_lock().await,
            BN3_BEFORE_LOCK,
            "refusal writes nothing"
        );
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    #[tokio::test]
    async fn marker_write_failure_is_a_warning_not_a_failure() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        // A rogue DIRECTORY squatting on the marker path: prepare_tgz_dest
        // uses create_dir_all (the uuid dir is never wiped), so the pack
        // and the lock rewrite succeed and only write_marker's
        // rename-over-a-directory fails.
        tokio::fs::create_dir_all(fx.root().join(format!(
            ".socket/vendor/npm/{UUID}/{}",
            crate::vendor::state::VENDOR_MARKER_FILE
        )))
        .await
        .unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            entry.is_some(),
            "the marker is informational; vendoring completes"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_marker_write_failed"),
            "{warnings:?}"
        );
        assert_eq!(
            fx.read_lock().await,
            BN3_AFTER_LOCK.replace(SPIKE_INTEGRITY, &fx.actual_integrity().await),
            "the lock rewrite is unaffected by the marker failure"
        );
    }

    // ── revert lock-read arms (non-empty wiring) ──────────────────────────

    #[tokio::test]
    async fn revert_missing_lock_warns_and_still_removes_the_artifact() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::remove_file(fx.root().join(BUN_LOCK))
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lockfile_missing"
                    && w.detail.contains("cannot be restored")),
            "{:?}",
            outcome.warnings
        );
        assert!(
            outcome
                .warnings
                .iter()
                .all(|w| w.code != REINSTALL_REQUIRED),
            "nothing restored, so nothing for Bun to keep (#764): {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact, "a missing lock is not a drift-keep");
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "no lock ⇒ nothing references the artifact ⇒ deletion proceeds"
        );
    }

    #[tokio::test]
    async fn revert_unreadable_lock_fails_closed_with_wiring_to_replay() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        // Not UTF-8: read_to_string fails with a non-NotFound error.
        tokio::fs::write(fx.root().join(BUN_LOCK), [0xff, 0xfe, b'x'])
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(!outcome.success, "an unreadable lock must fail the revert");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot read bun.lock"),
            "{:?}",
            outcome.error
        );
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "artifact untouched on failure"
        );
    }

    /// `--preserve-state` with real wiring: the lock restore runs, the
    /// artifact dir stays, and `kept_artifact` stays false (reserved for
    /// drift-keeps per the `RevertOpts` doc). A later plain revert finds the
    /// lock already converged (silent no-op) and finishes the cleanup.
    #[tokio::test]
    async fn preserve_state_revert_restores_wiring_and_keeps_artifact() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let tgz_path = fx.root().join(fx.rel_tgz());

        let outcome = revert_bun_opts(
            &entry,
            fx.root(),
            RevertOpts {
                dry_run: false,
                keep_artifact: true,
            },
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(lock_warnings(&outcome).is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact, "preserve-state is not a drift-keep");
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK, "wiring restored");
        assert!(tgz_path.exists(), "artifact deliberately kept");

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            lock_warnings(&outcome).is_empty(),
            "converged records are silent: {:?}",
            outcome.warnings
        );
        assert!(!tgz_path.exists());
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    // ── revert_one_record fail-closed drift arms ──────────────────────────

    /// A poisoned record (unknown kind, or no key) is left alone with the
    /// stable drift code — a wrong code here would delete the artifact out
    /// from under a lock the revert just refused to touch.
    #[tokio::test]
    async fn poisoned_record_unknown_kind_or_missing_key_drift_keeps() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let lock_vendored = fx.read_lock().await;

        let mut unknown_kind = entry.clone();
        unknown_kind.wiring[0].kind = "bogus".to_string();
        let mut missing_key = entry.clone();
        missing_key.wiring[0].key = None;

        for (poisoned, want) in [
            (unknown_kind, "unknown wiring kind"),
            (missing_key, "has no key"),
        ] {
            let outcome = revert_bun(&poisoned, fx.root(), false).await;
            assert!(outcome.success, "{want}: {:?}", outcome.error);
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_lock_entry_drifted" && w.detail.contains(want)),
                "{want}: {:?}",
                outcome.warnings
            );
            assert!(outcome.kept_artifact, "{want}: fail-closed keep");
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_artifact_kept"),
                "{want}: the keep must be surfaced: {:?}",
                outcome.warnings
            );
            assert_eq!(
                fx.read_lock().await,
                lock_vendored,
                "{want}: lock untouched (still vendored)"
            );
            assert!(
                fx.root().join(fx.rel_tgz()).exists(),
                "{want}: artifact kept"
            );
        }
    }

    #[tokio::test]
    async fn vanished_packages_section_drift_keeps() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        // The user replaced the lock wholesale; no packages section remains.
        let gutted = "{\n  \"lockfileVersion\": 1,\n}\n";
        tokio::fs::write(fx.root().join(BUN_LOCK), gutted)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("no packages section")
                    && w.detail.contains("left-pad")),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact, "drift-skip keeps the artifact");
        assert_eq!(fx.read_lock().await, gutted, "gutted lock left alone");
        assert!(fx.root().join(fx.rel_tgz()).exists(), "artifact kept");
    }

    /// #665: `bun remove left-pad` deleted the vendored entry line, so
    /// nothing in bun.lock resolves through the artifact any more. A
    /// vanished entry is not drift: the revert succeeds and removes the
    /// unreferenced artifact instead of keeping it (and the ledger entry)
    /// forever.
    #[tokio::test]
    async fn vanished_entry_drops_the_unreferenced_artifact() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        // Delete only the vendored entry line; the packages braces stay.
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap();
        let live = fx.read_lock().await;
        let without_entry = live.replace(&format!("{new_line}\n"), "");
        assert_ne!(without_entry, live, "the entry line must actually go");
        tokio::fs::write(fx.root().join(BUN_LOCK), &without_entry)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_removed"
                    && w.detail.contains("no longer exists; nothing to restore")),
            "{:?}",
            outcome.warnings
        );
        assert!(
            outcome
                .warnings
                .iter()
                .all(|w| w.code != REINSTALL_REQUIRED),
            "a removed dependency is pruned by a plain `bun install` (#764): {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert_eq!(fx.read_lock().await, without_entry, "nothing rewritten");
        assert!(
            !fx.root().join(fx.rel_tgz()).exists(),
            "unreferenced artifact removed"
        );
    }

    // ── one key on two lines, and tuples the ledger never saw (VBV-D3) ───

    /// `BN3_BEFORE_LOCK` with its one entry line twice: what a merge that
    /// kept both sides leaves.
    fn duplicated_lock() -> String {
        let line = BN3_BEFORE_LOCK
            .lines()
            .find(|l| l.contains("\"left-pad\": ["))
            .unwrap();
        let lock = BN3_BEFORE_LOCK.replacen(&format!("{line}\n"), &format!("{line}\n{line}\n"), 1);
        assert_eq!(lock.matches("\"left-pad\": [").count(), 2);
        lock
    }

    /// REGRESSION (VBV-D3): a lock holding the entry to rewrite on two
    /// lines was vendored on both and reverted on one. It is refused
    /// before any write, in the vendoring and in the download plan's gate.
    #[tokio::test]
    async fn an_entry_listed_twice_is_refused_before_any_write() {
        let lock = duplicated_lock();
        for dry_run in [true, false] {
            let fx = fixture_with(&lock, "node_modules/left-pad").await;
            match fx.vendor(dry_run).await {
                VendorOutcome::Refused { code, detail } => {
                    assert_eq!(code, "vendor_lockfile_version_unsupported", "{detail}");
                    assert!(
                        detail.contains("`left-pad`") && detail.contains("more than once"),
                        "{detail}"
                    );
                }
                other => panic!("dry run {dry_run}: expected a refusal, got {other:?}"),
            }
            assert_eq!(fx.read_lock().await, lock);
            assert!(!fx.root().join(".socket/vendor").exists());
            assert_eq!(
                preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await,
                [Err("vendor_lockfile_version_unsupported")]
            );
        }
        // Another key twice is not this package's entry: it vendors.
        let other = BN4C_BEFORE_LOCK.replacen(
            "    \"left-pad\": [\"left-pad@1.2.0\"",
            "    \"left-pad\": [\"left-pad@1.2.0\", \"\", {}, \"sha512-AA==\"],\n    \"left-pad\": [\"left-pad@1.2.0\"",
            1,
        );
        assert_ne!(other, BN4C_BEFORE_LOCK);
        let fx = fixture_with(&other, "node_modules/haspad/node_modules/left-pad").await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success && entry.is_some(), "{result:?}");
    }

    /// VBV-D3 for a ledger an earlier release wrote from such a lock: two
    /// records of one key, both lines vendored. Each record restores its
    /// own line, so the lock comes back whole and the artifact goes.
    #[tokio::test]
    async fn two_records_of_one_key_each_restore_their_own_line() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let vendored = fx.read_lock().await;
        let both = vendored.replacen(
            &format!("{new_line}\n"),
            &format!("{new_line}\n{new_line}\n"),
            1,
        );
        assert_ne!(both, vendored);
        tokio::fs::write(fx.root().join(BUN_LOCK), &both)
            .await
            .unwrap();
        let record = entry.wiring[0].clone();
        entry.wiring.push(record);

        let dry = revert_bun(&entry, fx.root(), true).await;
        assert!(dry.success && !dry.kept_artifact, "{dry:?}");
        assert_eq!(fx.read_lock().await, both, "a dry run writes nothing");
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success && !outcome.kept_artifact, "{outcome:?}");
        assert_eq!(fx.read_lock().await, duplicated_lock());
        assert!(!fx.root().join(fx.rel_tgz()).exists());
    }

    /// VBV-D3's invariant: the artifact goes only when no `packages` entry
    /// still resolves through it. A tuple the ledger has no record of (a
    /// nested entry Bun wrote for a later dependent, a line a merge
    /// brought back) keeps the artifact and the ledger entry, named in a
    /// `vendor_revert_residual_reference` warning, while the recorded
    /// entry is restored; once that tuple is gone the revert finishes.
    #[tokio::test]
    async fn a_tuple_the_ledger_never_recorded_keeps_the_artifact() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let stray = new_line.replacen("\"left-pad\"", "\"other/left-pad\"", 1);
        let vendored = fx.read_lock().await;
        let with_stray = vendored.replacen(
            &format!("{new_line}\n"),
            &format!("{new_line}\n{stray}\n"),
            1,
        );
        assert_ne!(with_stray, vendored);
        tokio::fs::write(fx.root().join(BUN_LOCK), &with_stray)
            .await
            .unwrap();
        let restored = BN3_BEFORE_LOCK.replacen("  }\n}\n", &format!("{stray}\n  }}\n}}\n"), 1);
        assert_ne!(restored, BN3_BEFORE_LOCK);

        for dry_run in [true, false] {
            let outcome = revert_bun(&entry, fx.root(), dry_run).await;
            assert!(outcome.success && outcome.kept_artifact, "{outcome:?}");
            assert!(outcome.kept_for_residual_reference(), "{outcome:?}");
            let reference = outcome
                .warnings
                .iter()
                .find(|w| w.code == crate::vendor::RESIDUAL_REFERENCE_CODE)
                .unwrap_or_else(|| panic!("{outcome:?}"));
            assert!(
                reference.detail.contains("`other/left-pad`"),
                "{reference:?}"
            );
            assert_eq!(
                &fx.read_lock().await,
                if dry_run { &with_stray } else { &restored },
                "dry run {dry_run}"
            );
            assert!(fx.root().join(fx.rel_tgz()).exists(), "artifact kept");
        }

        tokio::fs::write(fx.root().join(BUN_LOCK), BN3_BEFORE_LOCK)
            .await
            .unwrap();
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success && !outcome.kept_artifact, "{outcome:?}");
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK);
        assert!(!fx.root().join(fx.rel_tgz()).exists());
    }

    /// #665 guard: the recorded entry vanished but another entry line still
    /// resolves through the artifact, so it is kept like a drift-skip.
    #[tokio::test]
    async fn vanished_entry_keeps_the_artifact_while_the_lock_references_it() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap();
        let live = fx.read_lock().await;
        // Re-key the entry (`"left-pad"` → `"other/left-pad"`): the
        // recorded key is gone, the tuple still points into our uuid dir.
        let rekeyed_line = new_line.replacen("\"left-pad\"", "\"other/left-pad\"", 1);
        assert_ne!(rekeyed_line, new_line, "the re-key must hit");
        let rekeyed = live.replace(new_line, &rekeyed_line);
        tokio::fs::write(fx.root().join(BUN_LOCK), &rekeyed)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.kept_artifact, "{:?}", outcome.warnings);
        assert_eq!(fx.read_lock().await, rekeyed, "nothing rewritten");
        assert!(fx.root().join(fx.rel_tgz()).exists(), "artifact kept");
    }

    /// KEEP-GATE LIVENESS (the `drift_skipped` contract in mod.rs): a record
    /// whose live line already equals its recorded pre-vendor original — the
    /// user restored it by hand — is a silent no-op, never drift, so the
    /// revert still finishes the artifact cleanup instead of re-flagging the
    /// restored line (and ratcheting the keep) forever.
    #[tokio::test]
    async fn hand_restored_original_line_is_silent_and_cleanup_completes() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap();
        let original_line = entry.wiring[0]
            .original
            .as_ref()
            .and_then(Value::as_str)
            .unwrap();
        let hand_restored = fx.read_lock().await.replace(new_line, original_line);
        assert_eq!(
            hand_restored, BN3_BEFORE_LOCK,
            "hand-restore = the pre-vendor lock"
        );
        tokio::fs::write(fx.root().join(BUN_LOCK), &hand_restored)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            lock_warnings(&outcome).is_empty(),
            "already-converged is silent: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK);
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "cleanup completes"
        );
    }

    // ── digest-less re-saves (Bun 1.1.39–1.3.9, every text-lock release below 1.3.10) ─────────────────────────
    // Those releases re-save our local-tarball 3-tuple WITHOUT its sha512
    // on any later lock re-save (`bun add`, `bun install` after a manifest
    // change) — verified on real 1.2.23 and 1.3.9; 1.3.10+ keep it. The
    // 2-tuple `["name@.socket/vendor/npm/<uuid>/leaf", {meta}]` is still
    // our wiring: re-runs stay in sync (and heal the digest back, recording
    // nothing), `repair` rebuilds through it, and revert unwinds it.

    /// Strip the trailing integrity element of a 3-tuple line the way Bun
    /// < 1.3.10 re-saves it (any `\r` kept).
    fn drop_digest(line: &str) -> String {
        let cut = line
            .rfind(", \"sha512-")
            .unwrap_or_else(|| panic!("no sha512 element in {line}"));
        let tail = if line.trim_end_matches('\r').ends_with("],") {
            "],"
        } else {
            "]"
        };
        let cr = if line.ends_with('\r') { "\r" } else { "" };
        format!("{}{tail}{cr}", &line[..cut])
    }

    /// The wired line of `entry` and the lock with that line's digest dropped.
    fn digestless_lock(wired: &str, entry: &VendorEntry) -> (String, String) {
        let new_line = entry.wiring[0]
            .new
            .as_ref()
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let digestless = drop_digest(&new_line);
        assert!(!digestless.contains("sha512-"), "{digestless}");
        assert!(wired.contains(&new_line), "{wired}");
        (new_line.clone(), wired.replacen(&new_line, &digestless, 1))
    }

    #[tokio::test]
    async fn digestless_rerun_is_already_patched_and_heals_the_digest_without_a_record() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let wired = fx.read_lock().await;
        let (_, digestless) = digestless_lock(&wired, &entry);
        tokio::fs::write(fx.root().join(BUN_LOCK), &digestless)
            .await
            .unwrap();

        // Re-run: in sync (AlreadyPatched, no entry), NOT
        // `vendor_lock_entry_not_found`; the digest is healed on disk and the
        // lock is byte-identical to the post-vendor lock again.
        let (result, rerun_entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(rerun_entry.is_none(), "an in-sync re-run records nothing");
        assert!(
            result
                .files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "{:?}",
            result.files_verified
        );
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        assert_eq!(
            fx.read_lock().await,
            wired,
            "digest healed back to the 3-tuple"
        );

        // The healed lock reverts through the ORIGINAL entry byte-exactly.
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(lock_warnings(&outcome).is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK);
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// Revert straight over the digest-less line (no re-run in between —
    /// `rollback` right after a `bun add`): the path claims the line, the
    /// registry original comes back, the artifact goes, no drift warning.
    #[tokio::test]
    async fn digestless_tuple_revert_restores_the_registry_line() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let (_, digestless) = digestless_lock(&fx.read_lock().await, &entry);
        tokio::fs::write(fx.root().join(BUN_LOCK), &digestless)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            lock_warnings(&outcome).is_empty(),
            "a digest-less spelling of our own tuple is not drift: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK);
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// CRLF lock: the digest-less re-save keeps `\r`; the heal keeps every
    /// line's `\r\n` and revert lands byte-exact on the CRLF original.
    #[tokio::test]
    async fn digestless_crlf_lock_heals_and_reverts_byte_exact() {
        let crlf_before = BN3_BEFORE_LOCK.replace('\n', "\r\n");
        let fx = fixture_with(&crlf_before, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let wired = fx.read_lock().await;
        let (new_line, digestless) = digestless_lock(&wired, &entry);
        assert!(
            new_line.ends_with('\r'),
            "wired line carries its \\r: {new_line:?}"
        );
        tokio::fs::write(fx.root().join(BUN_LOCK), &digestless)
            .await
            .unwrap();

        let (result, rerun_entry, _) = expect_done(fx.vendor(false).await);
        assert!(
            result.success && rerun_entry.is_none(),
            "{:?}",
            result.error
        );
        let healed = fx.read_lock().await;
        assert_eq!(healed, wired, "CRLF heal is byte-exact");
        assert_eq!(healed.matches('\n').count(), healed.matches("\r\n").count());

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(
            outcome.success && lock_warnings(&outcome).is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read_lock().await, crlf_before);
    }

    /// The upgraded-workspace case (the matrix's `already-vendored-workspace`
    /// shape on Bun 1.1.39–1.3.9): vendored, then a member added and `bun
    /// install` re-saved the lock digest-less. The in-sync re-run must stay
    /// AlreadyPatched (the v1 workspace gate fires only on a run that would
    /// WRITE a new local tuple) and heal the digest; revert restores the
    /// grown lock with the registry line back.
    #[tokio::test]
    async fn digestless_rerun_on_v1_workspace_lock_is_already_patched_and_heals() {
        for version in [0u64, 1] {
            let (fx, entry, lock) = vendored_then_workspace_added(version).await;
            let (_, digestless) = digestless_lock(&lock, &entry);
            tokio::fs::write(fx.root().join(BUN_LOCK), &digestless)
                .await
                .unwrap();
            let (result, rerun_entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "v{version}: {:?}", result.error);
            assert!(
                rerun_entry.is_none(),
                "v{version}: in-sync re-run records nothing"
            );
            assert!(
                result
                    .files_verified
                    .iter()
                    .all(|v| v.status == VerifyStatus::AlreadyPatched),
                "v{version}: {:?}",
                result.files_verified
            );
            assert_eq!(fx.read_lock().await, lock, "v{version}: digest healed");

            let outcome = revert_bun(&entry, fx.root(), false).await;
            assert!(
                outcome.success && lock_warnings(&outcome).is_empty(),
                "v{version}: {outcome:?}"
            );
            let original_line = entry.wiring[0]
                .original
                .as_ref()
                .and_then(Value::as_str)
                .unwrap();
            let new_line = entry.wiring[0]
                .new
                .as_ref()
                .and_then(Value::as_str)
                .unwrap();
            assert_eq!(
                fx.read_lock().await,
                lock.replacen(new_line, original_line, 1),
                "v{version}: the grown lock with the registry line put back"
            );
        }
    }

    /// `repair` on a digest-less lock: the artifact is gone, the lock still
    /// points at it (2-tuple). The rebuild routes through `vendor_bun`, must
    /// pass the has-match preflight (the 2-tuple IS our instance), rebuild
    /// the tarball and heal the digest — never refuse
    /// `vendor_lock_entry_not_found` and leave the lock pointing at ENOENT.
    #[tokio::test]
    async fn rebuild_on_missing_tarball_through_a_digestless_lock_succeeds() {
        for version in [0u64, 1, 2] {
            let (fx, entry, lock) = vendored_then_workspace_added(version).await;
            let (_, digestless) = digestless_lock(&lock, &entry);
            tokio::fs::write(fx.root().join(BUN_LOCK), &digestless)
                .await
                .unwrap();
            let tgz = fx.root().join(fx.rel_tgz());
            tokio::fs::remove_file(&tgz).await.unwrap();

            let (result, rebuilt_entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "v{version}: {:?}", result.error);
            assert!(tgz.is_file(), "v{version}: the tarball must be rebuilt");
            assert_eq!(
                fx.read_lock().await,
                lock,
                "v{version}: the rebuilt digest is re-pinned into the healed 3-tuple"
            );
            // No artifact stood witness for the dropped digest, so this is
            // a re-pin, not a silent heal: a fresh entry carries the rebuilt
            // fingerprint for the ledger (its `original` is refilled from
            // the replaced entry by `carry_forward_wiring`).
            let rebuilt_entry =
                rebuilt_entry.expect("a rebuild through a digest-less line returns an entry");
            assert_eq!(rebuilt_entry.artifact.path, fx.rel_tgz());
            assert!(rebuilt_entry.wiring[0].original.is_none(), "v{version}");
        }
    }

    /// The digest-less line's artifact is PRESENT but no longer the bytes
    /// the lock was written from (a service-prebuilt tarball replaced by a
    /// local pack, or vice versa). The tuple cannot say which digest it
    /// pinned, so this is a re-pin with a fresh entry — never a silent heal
    /// that would leave the ledger's fingerprint pointing at other bytes
    /// (`repair`'s post-verify then rejects the rebuild and deletes it).
    #[tokio::test]
    async fn digestless_tuple_over_different_artifact_bytes_is_repinned_with_a_fresh_entry() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let wired = fx.read_lock().await;
        let (_, digestless) = digestless_lock(&wired, &entry);
        tokio::fs::write(fx.root().join(BUN_LOCK), &digestless)
            .await
            .unwrap();
        // Different artifact bytes at the same path.
        tokio::fs::write(fx.root().join(fx.rel_tgz()), b"not the packed tarball")
            .await
            .unwrap();

        let (result, repinned, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let repinned = repinned.expect("differing bytes force a re-pin with a fresh entry");
        assert_eq!(
            fx.read_lock().await,
            wired,
            "the line is re-pinned to the freshly packed digest"
        );
        assert_eq!(
            repinned.artifact.sha256, entry.artifact.sha256,
            "the fresh entry fingerprints the re-staged (deterministic) pack"
        );
        assert!(repinned.wiring[0].original.is_none());
        assert_eq!(
            repinned.wiring[0].new.as_ref().and_then(Value::as_str),
            entry.wiring[0].new.as_ref().and_then(Value::as_str)
        );
    }

    /// A digest-less 2-tuple pointing at ANOTHER uuid for the same leaf is
    /// not this entry's wiring on revert: drift-kept with the warning, the
    /// lock and artifact left alone (mirrors the 3-tuple stale-uuid rule).
    #[tokio::test]
    async fn digestless_tuple_of_another_uuid_is_drift_on_revert() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let (_, digestless) = digestless_lock(&fx.read_lock().await, &entry);
        let foreign = digestless.replace(UUID, UUID_B);
        assert_ne!(foreign, digestless);
        tokio::fs::write(fx.root().join(BUN_LOCK), &foreign)
            .await
            .unwrap();

        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted" && w.detail.contains("left-pad")),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact, "drift keeps the artifact");
        assert_eq!(fx.read_lock().await, foreign, "lock untouched");
    }

    /// A re-vendor under a NEW uuid rewrites our own earlier tuple, so its
    /// record carries `original: None` by design (never record a stale
    /// `.socket/vendor/` pointer as the "original"). Reverting that record
    /// has no pre-vendor tuple to restore: it must surface the gap loudly
    /// (pointing at `bun install`) and drift-keep — never guess a registry
    /// tuple.
    #[tokio::test]
    async fn revendored_entry_with_no_recorded_original_drift_keeps() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (result_a, _, _) = expect_done(fx.vendor(false).await);
        assert!(result_a.success, "{:?}", result_a.error);

        // Second vendor of the SAME name@version under UUID_B: classify
        // sees our UUID tuple (TupleShape::Ours), so the rewrite records no
        // original.
        let mut record_b = fx.record.clone();
        record_b.uuid = UUID_B.to_string();
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let (result_b, entry_b, _) = expect_done(
            crate::vendor::test_support::vendor_bun(
                "pkg:npm/left-pad@1.3.0",
                &fx.installed,
                fx.root(),
                &record_b,
                &sources,
                "2026-06-09T00:00:00Z",
                false,
                false,
                None,
            )
            .await,
        );
        assert!(result_b.success, "{:?}", result_b.error);
        let entry_b = entry_b.unwrap();
        assert!(
            entry_b.wiring[0].original.is_none(),
            "rewriting our own stale tuple records no original: {:?}",
            entry_b.wiring[0].original
        );
        let uuid_b_line =
            format!("\"left-pad\": [\"left-pad@.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz\"");
        assert!(fx.read_lock().await.contains(&uuid_b_line));

        let outcome = revert_bun(&entry_b, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("no recorded pre-vendor original")
                    && w.detail.contains("bun install")),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact);
        assert!(
            fx.read_lock().await.contains(&uuid_b_line),
            "the live tuple is left as-is, never guessed at"
        );
        assert!(
            fx.root()
                .join(format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz"))
                .exists(),
            "artifact kept while the lock still points at it"
        );

        // SUSPECTED BUG 3 (documented, not endorsed): after the advertised
        // remediation — `bun install` re-resolves the entry from the
        // registry — the revert STILL drift-keeps ("re-resolved since
        // vendoring"), so an original:None record's keep can never
        // converge. Pinned as current behavior; flip these asserts when the
        // ratchet is fixed.
        tokio::fs::write(fx.root().join(BUN_LOCK), BN3_BEFORE_LOCK)
            .await
            .unwrap();
        let outcome = revert_bun(&entry_b, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("re-resolved since vendoring")),
            "{:?}",
            outcome.warnings
        );
        assert!(
            outcome.kept_artifact,
            "the ratchet: still kept after the advertised remediation"
        );
    }

    // ── unix error injection: lock-write / restore-write / removal ────────

    /// Chmod `path` to `mode`, restoring 0o755 on drop so TempDir cleanup
    /// (and a panicking assert mid-test) never leaves an undeletable tree.
    #[cfg(unix)]
    struct ModeGuard(PathBuf);

    #[cfg(unix)]
    impl ModeGuard {
        fn set(path: &Path, mode: u32) -> Self {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            Self(path.to_path_buf())
        }
    }

    #[cfg(unix)]
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    /// Write failures fail closed on unix: a read-only project root makes
    /// the vendor's bun.lock commit and the revert's restore write fail, and
    /// a read-only `.socket/vendor/npm` makes the artifact removal fail —
    /// and a re-run converges once the permission is fixed.
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_write_failures_fail_closed() {
        if unsafe { libc::geteuid() } == 0 {
            return; // chmod is advisory for root — the failures never fire
        }

        // Vendor: the tarball is already packed (.socket stays writable)
        // when the lock write fails — the atomic write stages its temp file
        // in the read-only root.
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let guard = ModeGuard::set(fx.root(), 0o555);
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        drop(guard);
        assert!(!result.success, "a read-only root must fail the lock write");
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write bun.lock"),
            "{:?}",
            result.error
        );
        assert!(entry.is_none(), "no ledger entry for a failed wiring");
        assert_eq!(fx.read_lock().await, BN3_BEFORE_LOCK, "lock untouched");
        // The freshly packed uuid dir is unwound on this failure path
        // (done_failure_unstage, matching yarn at the same phase) — no
        // ledger entry ever points at it, so leaving it behind would be an
        // untracked husk `--revert` could never clean.
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "no orphaned artifact husk may remain (nothing tracks it)"
        );

        // Revert: the restore write fails, deletion is never reached.
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let lock_vendored = fx.read_lock().await;
        let guard = ModeGuard::set(fx.root(), 0o555);
        let outcome = revert_bun(&entry, fx.root(), false).await;
        drop(guard);
        assert!(!outcome.success, "read-only root must fail the restore");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write bun.lock"),
            "{:?}",
            outcome.error
        );
        assert_eq!(fx.read_lock().await, lock_vendored, "lock untouched");
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "artifact survives the failed restore (deletion never reached)"
        );

        // Revert: the lock restore lands, the uuid-dir removal fails — and
        // a re-run converges once the permission is fixed.
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let guard = ModeGuard::set(&fx.root().join(".socket/vendor/npm"), 0o555);
        let outcome = revert_bun(&entry, fx.root(), false).await;
        drop(guard);
        assert!(!outcome.success, "a read-only parent must fail the removal");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot remove .socket/vendor/npm/"),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            fx.read_lock().await,
            BN3_BEFORE_LOCK,
            "the lock restore ran before the failed removal"
        );
        let outcome = revert_bun(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            lock_warnings(&outcome).is_empty(),
            "the converged re-run is silent: {:?}",
            outcome.warnings
        );
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "the re-run converges and removes the uuid dir"
        );
    }

    /// A FIFO planted as bun.lock must fail the revert fast instead of
    /// wedging it forever in an `open(2)` waiting for a writer (the vendor
    /// and preflight halves already read through the guarded reader).
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lock_fails_fast_instead_of_wedging_revert() {
        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let lock_path = fx.root().join(BUN_LOCK);
        tokio::fs::remove_file(&lock_path).await.unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(&lock_path)
            .status()
            .unwrap()
            .success());

        let deadline = std::time::Duration::from_secs(5);
        let revert = revert_bun(&entry, fx.root(), false);
        let Ok(outcome) = tokio::time::timeout(deadline, revert).await else {
            // On timeout the open is wedged in a `spawn_blocking` thread the
            // runtime waits for on shutdown; connect a non-blocking writer
            // to release it so the test can FAIL instead of hanging the
            // suite.
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&lock_path);
            panic!("the revert lock read must fail fast on a FIFO");
        };
        assert!(!outcome.success, "a non-regular lock must fail the revert");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot read bun.lock"),
            "{:?}",
            outcome.error
        );
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "artifact survives the failure"
        );
    }

    // ── download-plan pre-flight parity ───────────────────────────────────

    /// `(the plan's verdict, the loop's own outcome)` for the fixture's
    /// package — the pre-flight first, since a successful vendor rewrites
    /// the lock it would then read.
    async fn preflight_then_vendor(
        fx: &Fixture,
    ) -> (Result<(), &'static str>, Result<(), &'static str>) {
        let planned = preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)])
            .await
            .remove(0);
        let looped = match fx.vendor(false).await {
            VendorOutcome::Refused { code, .. } => Err(code),
            VendorOutcome::Done { .. } => Ok(()),
        };
        (planned, looped)
    }

    /// The vendor loop's download plan gates each package with this
    /// backend's own pre-flight (`preflight_packages`): the lock read and
    /// parsed once, then the instance and workspace gates per package. Same
    /// code wherever the loop refuses, admitted wherever it vendors.
    #[tokio::test]
    async fn preflight_agrees_with_the_loop_on_every_pre_service_refusal() {
        let (planned, looped) =
            preflight_then_vendor(&fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await)
                .await;
        assert_eq!(
            (planned, looped),
            (Ok(()), Ok(())),
            "the plain fixture vendors"
        );

        let absent = BN3_BEFORE_LOCK.replace("left-pad@1.3.0", "left-pad@1.2.0");
        let v4 = BN3_BEFORE_LOCK.replace("\"lockfileVersion\": 1,", "\"lockfileVersion\": 4,");
        let malformed = BN3_BEFORE_LOCK.replace(
            "    \"left-pad\": [\"left-pad@1.3.0\", \"\", {}, \"sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==\"],",
            "    \"left-pad\": {\"not\": \"a tuple\"},",
        );
        assert_ne!(malformed, BN3_BEFORE_LOCK, "replacement must hit");
        let workspace_v1 = as_workspace_lock(BN3_BEFORE_LOCK, 1);
        let cases: [(&str, &str, &str); 4] = [
            ("absent entry", &absent, "vendor_lock_entry_not_found"),
            (
                "lockfileVersion 4",
                &v4,
                "vendor_lockfile_version_unsupported",
            ),
            (
                "out-of-grammar packages line",
                &malformed,
                "vendor_lockfile_version_unsupported",
            ),
            (
                "pre-v2 workspace lock",
                &workspace_v1,
                "vendor_bun_workspace_unsupported",
            ),
        ];
        for (label, lock, code) in cases {
            let (planned, looped) =
                preflight_then_vendor(&fixture_with(lock, "node_modules/left-pad").await).await;
            assert_eq!(looped, Err(code), "{label}: the loop's own refusal");
            assert_eq!(
                planned, looped,
                "{label}: the plan must refuse as the loop does"
            );
        }

        let fx = fixture_with(BN3_BEFORE_LOCK, "node_modules/left-pad").await;
        tokio::fs::remove_file(fx.root().join(BUN_LOCK))
            .await
            .unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(looped, Err("vendor_lockfile_missing"));
        assert_eq!(planned, looped);
    }

    /// REGRESSION (#578): the vendor twin of the hosted hot loop. Every
    /// per-target scan (`classify_rewritable`, `bundled_matches`) ran the
    /// JSON-parsing bundled check on EVERY entry before the cheap spec
    /// match. Parsing the lock now decides it once per entry that spells
    /// `bundled`; the per-target scans read that answer and parse nothing.
    #[test]
    fn bundled_check_runs_only_on_matching_entries() {
        use crate::vendor::bun_lock_text::{parse_packages_section, BUNDLED_CHECKS};

        const ENTRIES: usize = 200;
        let mut lines = vec!["{".to_string(), "  \"packages\": {".to_string()];
        lines.extend(
            (0..ENTRIES).map(|i| {
                format!("    \"pkg{i}\": [\"pkg{i}@1.0.0\", \"\", {{}}, \"sha512-OLD==\"],")
            }),
        );
        lines.push(
            "    \"parent/pkg0\": [\"pkg0@1.0.0\", \"\", { \"bundled\": true }, \"sha512-OLD==\"],"
                .to_string(),
        );
        lines.extend(["  }".to_string(), "}".to_string()]);
        BUNDLED_CHECKS.with(|checks| checks.set(0));
        let entries: Vec<BunEntry> = parse_packages_section(&lines).unwrap();
        assert_eq!(
            BUNDLED_CHECKS.with(std::cell::Cell::get),
            1,
            "parsing reads the one meta that spells `bundled`"
        );

        BUNDLED_CHECKS.with(|checks| checks.set(0));
        let (spec, leaf) = ("pkg0@1.0.0", tgz_rel_leaf("pkg0", "1.0.0"));
        let rewritable = entries
            .iter()
            .filter(|e| classify_rewritable(e, spec, "pkg0", &leaf).is_some())
            .count();
        let bundled = bundled_matches(&entries, spec, "pkg0", &leaf);
        // The #497 user-tarball scan is a third per-target pass; with no
        // tarball entry for the target it must make no bundled check.
        let user_tarballs = user_tarball_matches(&entries, "pkg0", "1.0.0");
        let checks = BUNDLED_CHECKS.with(std::cell::Cell::get);

        assert_eq!(rewritable, 1, "only the registry tuple is rewritable");
        assert_eq!(bundled, vec!["parent/pkg0".to_string()]);
        assert!(user_tarballs.is_empty());
        // The scans read the parse's answer: no further meta is parsed
        // (before #578: 3 × 201).
        assert!(
            checks == 0,
            "{checks} bundled checks over {} entries",
            ENTRIES + 1
        );
    }
}
